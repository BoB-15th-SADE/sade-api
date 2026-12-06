"""APIs Spring Boot libraries register at runtime: Actuator, Spring Data REST, springdoc / springfox, Spring Security,
the authorization server and BasicErrorController's /error."""
import textwrap

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts

APP = """
package demo;
import org.springframework.boot.autoconfigure.SpringBootApplication;
@SpringBootApplication
public class App {}
"""


def pom(*artifacts, parent=None):
    deps = "".join(f"<dependency><groupId>x</groupId><artifactId>{a}</artifactId></dependency>" for a in artifacts)
    head = (f"<parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId>"
            f"<version>{parent}</version></parent>") if parent else ""
    return f"<project>{head}<artifactId>demo</artifactId><dependencies>{deps}</dependencies></project>"


def scan(*artifacts, config=None, java=None, parent=None, build=None):
    files = {"pom.xml": pom(*artifacts, parent=parent), "src/main/java/demo/App.java": APP}
    if build:
        files = {"build.gradle.kts": build, "src/main/java/demo/App.java": APP}
    if config:
        files["src/main/resources/application.yml"] = textwrap.dedent(config)
    for name, source in (java or {}).items():
        files[f"src/main/java/demo/{name}.java"] = textwrap.dedent(source)
    snapshot = SourceSnapshot(repo="acme/demo", url="https://github.com/acme/demo", commit="a" * 40, scan_root=None, files=files)
    return scan_snapshot(snapshot, "scan-1")


def library(artifacts, name=None):
    return {(api["method"], api["path"]): api for api in artifacts["code_inventory.json"]["apis"]
            if (api["code"].get("registration") or {}).get("kind") == "library-generated"
            and name in (None, api["code"]["registration"]["library"])}


def codes(artifacts):
    return {issue["code"] for issue in artifacts["code_inventory.json"]["scan"]["issues"]}


# ---------- Actuator ----------
def test_actuator_default_exposes_health_and_discovery_page():
    result = scan("spring-boot-starter-actuator")
    apis = library(result)
    assert set(apis) == {("GET", "/actuator"), ("GET", "/actuator/health"), ("GET", "/actuator/health/{path}")}
    health = apis[("GET", "/actuator/health")]
    assert (health["code"]["file"], health["service"]["name"]) == ("pom.xml", "service")
    assert health["fields"]["request"]["parameters"] == []
    assert apis[("GET", "/actuator/health/{path}")]["fields"]["request"]["parameters"][0]["name"] == "path"
    assert "/actuator/health/{path}" in result["OpenAPI/service.json"]["paths"]


def test_actuator_star_exposure_base_path_exclude_and_sensitive():
    apis = library(scan("spring-boot-starter-actuator", "micrometer-registry-prometheus", config="""
        management:
          endpoints:
            web:
              base-path: /manage
              exposure:
                include: "*"
                exclude: beans
              path-mapping:
                health: ping
        """))
    assert {("GET", "/manage/env"), ("GET", "/manage/prometheus"), ("GET", "/manage/ping")} <= set(apis)
    assert ("GET", "/manage/beans") not in apis
    assert ("POST", "/manage/shutdown") not in apis         # off unless enabled explicitly
    assert ("GET", "/manage/flyway") not in apis            # flyway is not in the build
    registration = apis[("GET", "/manage/env")]["code"]["registration"]
    assert registration["sensitive"]
    assert "management.endpoints.web.exposure.include" in {s["key"] for s in registration["settings"]}


def test_actuator_list_shutdown_read_only_unknown_and_yaml_list():
    result = scan("spring-boot-starter-actuator", config="""
        management.endpoints.web.exposure.include: [health, shutdown, loggers, gateway]
        management.endpoint.shutdown.enabled: true
        management.endpoint.loggers.access: read-only
        """)
    apis = library(result)
    assert ("POST", "/actuator/shutdown") in apis
    assert ("GET", "/actuator/loggers/{name}") in apis
    assert ("POST", "/actuator/loggers/{name}") not in apis
    assert "ACTUATOR_ENDPOINT_UNKNOWN" in codes(result)


def test_actuator_management_port_root_base_path_and_disabled():
    apis = library(scan("spring-boot-starter-actuator", config="""
        server.port: 8080
        management.server.port: 9090
        management.server.base-path: /ops
        """))
    assert apis[("GET", "/ops/actuator/health")]["code"]["registration"]["management_port"] == 9090
    assert set(library(scan("spring-boot-starter-actuator", config="management.endpoints.web.base-path: /\n"))) == {
        ("GET", "/health"), ("GET", "/health/{path}")}
    assert library(scan("spring-boot-starter-actuator", config="management.server.port: -1\n")) == {}


def test_actuator_custom_endpoint_and_explicit_controller_wins():
    apis = library(scan("spring-boot-starter-actuator", config='management.endpoints.web.exposure.include: "*"\n', java={
        "Features": """
            package demo;
            import org.springframework.boot.actuate.endpoint.annotation.*;
            @Endpoint(id = "features")
            public class Features {
                @ReadOperation public String all() { return ""; }
                @WriteOperation public void set(@Selector String name, boolean on) {}
            }
            """,
        "Health": """
            package demo;
            import org.springframework.web.bind.annotation.*;
            @RestController
            public class Health { @GetMapping("/actuator/health") public String h() { return "ok"; } }
            """}))
    assert ("GET", "/actuator/features") in apis
    assert apis[("POST", "/actuator/features/{name}")]["code"]["registration"]["custom_endpoint"]
    assert ("GET", "/actuator/health") not in apis           # the controller declares it


def test_actuator_boot_versions():
    assert ("GET", "/actuator/info") in library(scan("spring-boot-starter-actuator", parent="2.4.5"))
    assert ("GET", "/actuator/info") not in library(scan("spring-boot-starter-actuator", parent="3.2.0"))
    apis = library(scan("spring-boot-starter-actuator", parent="1.5.22.RELEASE",
                        config="endpoints.shutdown.enabled: true\nendpoints.env.enabled: false\n"))
    for path in ("/health", "/info", "/beans", "/mappings", "/trace", "/dump"):
        assert ("GET", path) in apis
    assert ("POST", "/shutdown") in apis
    assert ("GET", "/env") not in apis
    assert ("GET", "/actuator/health") not in apis


def test_no_application_class_means_no_library_apis():
    snapshot = SourceSnapshot(repo="acme/lib", url="https://github.com/acme/lib", commit="a" * 40, scan_root=None,
                              files={"pom.xml": pom("spring-boot-starter-actuator"),
                                     "src/main/java/demo/Util.java": "package demo;\npublic class Util {}\n"})
    assert library(scan_snapshot(snapshot, "scan-1")) == {}


# ---------- Spring Data REST ----------
def test_data_rest_crud_search_hidden_base_path_root_and_profile():
    apis = library(scan("spring-boot-starter-data-rest", config="spring.data.rest.base-path: /api\n", java={
        "Person": "package demo;\npublic class Person { public Long id; public String name; }\n",
        "PersonRepository": """
            package demo;
            import org.springframework.data.jpa.repository.JpaRepository;
            import org.springframework.data.rest.core.annotation.RestResource;
            public interface PersonRepository extends JpaRepository<Person, Long> {
                java.util.List<Person> findByName(String name);
                @RestResource(path = "older") java.util.List<Person> findByAgeGreaterThan(int age);
                @Override @RestResource(exported = false) void deleteById(Long id);
            }
            """}), "spring-data-rest")
    assert set(apis) == {("GET", "/api/people"), ("POST", "/api/people"), ("GET", "/api/people/{id}"), ("PUT", "/api/people/{id}"),
                         ("PATCH", "/api/people/{id}"), ("GET", "/api/people/search"), ("GET", "/api/people/search/findByName"),
                         ("GET", "/api/people/search/older"), ("GET", "/api"), ("GET", "/api/profile"),
                         ("GET", "/api/profile/people")}
    assert apis[("GET", "/api/people")]["code"]["registration"]["domain_type"] == "Person"
    assert apis[("GET", "/api/people")]["code"]["file"] == "src/main/java/demo/PersonRepository.java"


def test_data_rest_annotation_path_unexported_and_plain_repository():
    apis = library(scan("spring-boot-starter-data-rest", java={
        "Repos": """
            package demo;
            import org.springframework.data.repository.*;
            import org.springframework.data.rest.core.annotation.RepositoryRestResource;
            @RepositoryRestResource(path = "members")
            public interface Repos extends CrudRepository<Member, Long> {}
            """,
        "Hidden": """
            package demo;
            @org.springframework.data.rest.core.annotation.RepositoryRestResource(exported = false)
            public interface Hidden extends org.springframework.data.repository.CrudRepository<Secret, Long> {}
            """,
        "Categories": """
            package demo;
            public interface Categories extends org.springframework.data.repository.Repository<Category, Long> {
                Iterable<Category> findAll();
            }
            """}), "spring-data-rest")
    assert ("DELETE", "/members/{id}") in apis
    assert not any(path.startswith("/secrets") for _, path in apis)
    assert {key for key in apis if key[1].startswith("/categories")} == {("GET", "/categories")}


def test_data_rest_association_resources():
    apis = set(library(scan("spring-boot-starter-data-rest", java={
        "Owner": """
            package demo;
            import jakarta.persistence.*;
            @Entity public class Owner {
                @Id Long id;
                @OneToMany(mappedBy = "owner") java.util.List<Pet> pets;
                @ManyToOne Address address;
            }
            """,
        "Pet": "package demo;\n@jakarta.persistence.Entity public class Pet { @jakarta.persistence.ManyToOne Owner owner; }\n",
        "Address": "package demo;\npublic class Address { String city; }\n",
        "OwnerRepository": "package demo;\npublic interface OwnerRepository extends org.springframework.data.repository.CrudRepository<Owner, Long> {}\n",
        "PetRepository": "package demo;\npublic interface PetRepository extends org.springframework.data.repository.CrudRepository<Pet, Long> {}\n",
    }), "spring-data-rest"))
    for method in ("GET", "PUT", "PATCH", "DELETE"):
        assert (method, "/owners/{id}/pets") in apis
        assert (method, "/pets/{id}/owner") in apis
    assert ("GET", "/owners/{id}/pets/{propertyId}") in apis
    assert ("GET", "/pets/{id}/owner/{propertyId}") not in apis      # one owner, not a collection
    assert ("GET", "/owners/{id}/address") not in apis               # no repository: embedded, not a resource


# ---------- API docs ----------
def test_springdoc_paths_and_ui():
    apis = library(scan("springdoc-openapi-starter-webmvc-ui", config="springdoc.api-docs.path: /docs\nspringdoc.swagger-ui.path: /ui.html\n"),
                   "springdoc")
    assert set(apis) == {("GET", "/docs"), ("GET", "/docs.yaml"), ("GET", "/docs/swagger-config"), ("GET", "/ui.html"),
                         ("GET", "/swagger-ui/index.html")}


def test_springdoc_disabled_and_springfox():
    result = scan("springdoc-openapi-starter-webmvc-api", "springfox-boot-starter", config="springdoc.api-docs.enabled: false\n")
    assert library(result, "springdoc") == {}
    assert ("GET", "/v2/api-docs") in library(result, "springfox")


def test_springdoc_disabled_by_profile_with_explicit_profiles():
    files = {
        "pom.xml": pom("springdoc-openapi-starter-webmvc-ui"),
        "src/main/java/demo/App.java": APP,
        "src/main/resources/application.yml": "springdoc.api-docs.enabled: true\n",
        "src/main/resources/application-prod.yml": "springdoc.api-docs.enabled: false\nspringdoc.swagger-ui.enabled: false\n",
    }
    snapshot = SourceSnapshot(repo="acme/demo", url="https://github.com/acme/demo", commit="a" * 40, scan_root=None, files=files)
    result_no_profile = scan_snapshot(snapshot, "profile-springdoc-1")
    assert library(result_no_profile, "springdoc") != {}, "without profiles, springdoc APIs should appear"
    result_with_prod = scan_snapshot(snapshot, "profile-springdoc-2", profiles={"service": {"prod"}})
    assert library(result_with_prod, "springdoc") == {}, "with prod profile, springdoc should be disabled"


def test_profile_controller_filtered_with_explicit_profiles():
    files = {
        "pom.xml": pom(),
        "src/main/java/demo/App.java": APP,
        "src/main/java/demo/DevController.java": """package demo;
            @RestController @Profile("dev")
            class DevController { @GetMapping("/dev-info") String info() { return "dev"; } }""",
        "src/main/java/demo/ProdController.java": """package demo;
            @RestController @Profile("prod")
            class ProdController { @GetMapping("/health-ext") String health() { return "ok"; } }""",
        "src/main/resources/application.yml": "",
    }
    snapshot = SourceSnapshot(repo="acme/demo", url="https://github.com/acme/demo", commit="a" * 40, scan_root=None, files=files)
    result_no_profile = scan_snapshot(snapshot, "profile-filter-1")
    paths_no = {api["path"] for api in result_no_profile["code_inventory.json"]["apis"]}
    assert "/dev-info" in paths_no and "/health-ext" in paths_no, "without explicit profiles, both should appear"
    result_prod = scan_snapshot(snapshot, "profile-filter-2", profiles={"service": {"prod"}})
    paths_prod = {api["path"] for api in result_prod["code_inventory.json"]["apis"]}
    assert "/health-ext" in paths_prod, "prod controller should be active"
    assert "/dev-info" not in paths_prod, "dev controller should be filtered out"
    inactive = result_prod["code_inventory.json"].get("inactive_apis", [])
    assert any(api.get("path") == "/dev-info" for api in inactive), "dev API should be in inactive_apis"


# ---------- Spring Security ----------
def test_security_boot_default_chain():
    assert set(library(scan("spring-boot-starter-security"), "spring-security")) == {
        ("GET", "/login"), ("POST", "/login"), ("POST", "/logout"), ("GET", "/logout")}


def test_security_custom_login_page_and_oauth2():
    apis = library(scan("spring-boot-starter-security", "spring-boot-starter-oauth2-client",
                        config="spring.security.oauth2.client.registration.google.client-id: abc\n", java={"Sec": """
            package demo;
            public class Sec {
                SecurityFilterChain chain(HttpSecurity http) throws Exception {
                    http.formLogin(f -> f.loginPage("/signin")).oauth2Login(Customizer.withDefaults())
                        .logout(l -> l.logoutUrl("/bye"));
                    return http.build();
                }
            }
            """}), "spring-security")
    assert set(apis) == {("POST", "/signin"), ("POST", "/bye"), ("GET", "/oauth2/authorization/google"),
                         ("GET", "/login/oauth2/code/google")}
    assert apis[("POST", "/signin")]["code"]["file"] == "src/main/java/demo/Sec.java"


def test_oauth2_login_and_logout_evidence_uses_the_serving_chain():
    result = scan("spring-boot-starter-security", "spring-boot-starter-oauth2-client",
                  config="spring.security.oauth2.client.registration.acme.client-id: abc\n", java={
        "Sec": '''
            package demo;
            @Configuration class Sec {
                @Bean @Order(1) SecurityFilterChain admin(HttpSecurity http) throws Exception {
                    return http.securityMatcher("/admin").authorizeHttpRequests(a -> a.anyRequest().authenticated())
                        .httpBasic(Customizer.withDefaults()).build();
                }
                @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
                    http.authorizeHttpRequests(a -> a.requestMatchers("/public").permitAll().anyRequest().authenticated())
                        .oauth2Login(Customizer.withDefaults())
                        .logout(l -> l.clearAuthentication(true).invalidateHttpSession(true)
                            .logoutSuccessHandler(logoutHandler()));
                    return http.build();
                }
            }
        ''',
        "Controller": '''package demo;
            @RestController class Controller {
                @GetMapping("/public") String open() { return "ok"; }
                @GetMapping("/private") String protectedPage() { return "ok"; }
                @GetMapping("/admin") String admin() { return "ok"; }
            }
        ''',
    })
    validate_artifacts(result)
    doc = result["OpenAPI/service.json"]
    protected = doc["paths"]["/private"]["get"]
    assert protected["x-sade-authentication"] == "required"
    assert protected["x-sade-authentication-mechanism"] == "oauth2-login"
    assert "security" not in protected
    assert doc["components"]["securitySchemes"] == {"BasicAuth": {"type": "http", "scheme": "basic"}}
    assert doc["paths"]["/admin"]["get"]["security"] == [{"BasicAuth": []}]
    assert doc["paths"]["/public"]["get"]["security"] == []
    apis = library(result, "spring-security")
    for path in ("/login", "/oauth2/authorization/acme", "/login/oauth2/code/acme"):
        assert doc["paths"][path]["get"]["security"] == []
        assert apis["GET", path]["code"]["auth_evidence"]["mode"] == "anonymous"
    logout = apis["POST", "/logout"]["code"]["auth_evidence"]
    assert logout["mode"] == "anonymous"
    assert set(logout["declarations"][0]["values"]) == {
        "/logout", "clearAuthentication(true)", "invalidateHttpSession(true)", "logoutSuccessHandler(...)"}
    assert doc["paths"]["/logout"]["post"]["security"] == []
    assert "security" not in doc["paths"]["/logout"]["get"]
    unresolved = {i["at"]: i["detail"] for i in doc["x-sade"]["scan"]["issues"] if i["code"] == "SECURITY_UNRESOLVED"}
    assert set(unresolved) == {"/paths/~1private/get", "/paths/~1logout/get"}
    assert "session credential" in unresolved["/paths/~1private/get"]


def test_security_disabled_form_login_and_logout():
    assert library(scan("spring-boot-starter-security", java={"Sec": """
        package demo;
        public class Sec {
            SecurityFilterChain chain(HttpSecurity http) throws Exception {
                http.formLogin(AbstractHttpConfigurer::disable).logout(l -> l.disable()).httpBasic(Customizer.withDefaults());
                return http.build();
            }
        }
        """}), "spring-security") == {}


def test_authorization_server_from_gradle_kotlin_dsl():
    apis = library(scan(build='dependencies { implementation("org.springframework.boot:spring-boot-starter-security")\n'
                              'implementation("org.springframework.boot:spring-boot-starter-oauth2-authorization-server") }\n'))
    assert ("GET", "/login") in apis
    assert ("POST", "/oauth2/token") in apis


# ---------- /error ----------
def test_error_page_for_spring_mvc_only():
    assert set(library(scan("spring-boot-starter-web", config="server.error.path: /oops\n"), "spring-boot-error")) == {("GET", "/oops")}
    for artifact in ("spring-boot-starter-webmvc", "spring-webmvc"):          # Boot 4 starter, plain Spring MVC
        assert set(library(scan(artifact), "spring-boot-error")) == {("GET", "/error")}, artifact
    assert library(scan("springdoc-openapi-starter-webmvc-ui"), "spring-boot-error") == {}
    assert library(scan("spring-boot-starter-webflux"), "spring-boot-error") == {}
    assert library(scan("spring-boot-starter-web", java={"Errors": """
        package demo;
        @org.springframework.stereotype.Controller
        public class Errors implements org.springframework.boot.web.servlet.error.ErrorController {}
        """}), "spring-boot-error") == {}


# ---------- controllers outside the component scan ----------
COMMON = {
    "common/pom.xml": "<project><groupId>com.acme</groupId><artifactId>acme-common</artifactId></project>",
    "common/src/main/java/com/other/admin/AdminController.java": """
        package com.other.admin;
        import org.springframework.web.bind.annotation.*;
        @RestController @RequestMapping("/admin")
        public class AdminController { @PostMapping("/cache/clear") public void clear() {} }
        """,
    "common/src/main/java/com/other/admin/AdminAutoConfiguration.java": """
        package com.other.admin;
        @org.springframework.boot.autoconfigure.AutoConfiguration
        @org.springframework.boot.autoconfigure.condition.ConditionalOnProperty(prefix = "acme.admin", name = "enabled", matchIfMissing = true)
        @org.springframework.context.annotation.Import(AdminController.class)
        public class AdminAutoConfiguration {}
        """,
    "common/src/main/java/com/other/audit/AuditController.java": """
        package com.other.audit;
        import org.springframework.web.bind.annotation.*;
        @RestController
        public class AuditController { @GetMapping("/audit/events") public String events() { return ""; } }
        """,
    "common/src/main/java/com/other/audit/EnableAudit.java": """
        package com.other.audit;
        @java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)
        @org.springframework.context.annotation.Import(AuditController.class)
        public @interface EnableAudit {}
        """,
}


def scan_modules(app_annotations, extra=None, imports=""):
    files = {**COMMON, **(extra or {}),
             "app/pom.xml": ("<project><groupId>com.acme</groupId><artifactId>app</artifactId><dependencies><dependency>"
                             "<groupId>com.acme</groupId><artifactId>acme-common</artifactId></dependency></dependencies></project>"),
             "app/src/main/java/com/acme/app/App.java": f"package com.acme.app;\n{imports}\n{app_annotations}\npublic class App {{}}\n"}
    files = {path: textwrap.dedent(text) for path, text in files.items()}
    snapshot = SourceSnapshot(repo="acme/shop", url="https://github.com/acme/shop", commit="a" * 40, scan_root=None, files=files)
    result = scan_snapshot(snapshot, "scan-1")
    return {(api["method"], api["path"]): api["code"].get("registration") for api in result["code_inventory.json"]["apis"]}, codes(result)


IMPORTS = "common/src/main/resources/META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports"


def test_default_scan_misses_other_packages_and_auto_configuration_turns_on():
    apis, issues = scan_modules("@org.springframework.boot.autoconfigure.SpringBootApplication")
    assert apis == {}
    assert "CONTROLLER_NOT_IN_APPLICATION" in issues
    apis, _ = scan_modules("@org.springframework.boot.autoconfigure.SpringBootApplication",
                           {IMPORTS: "# auto-configurations\ncom.other.admin.AdminAutoConfiguration\n"})
    assert set(apis) == {("POST", "/admin/cache/clear")}
    assert apis[("POST", "/admin/cache/clear")]["kind"] == "library-controller"
    assert apis[("POST", "/admin/cache/clear")]["configuration"] == "com.other.admin.AdminAutoConfiguration"


def test_auto_configuration_switched_off_by_property_or_excluded():
    factories = {"common/src/main/resources/META-INF/spring.factories":
                 "org.springframework.boot.autoconfigure.EnableAutoConfiguration=\\\n  com.other.admin.AdminAutoConfiguration\n"}
    apis, issues = scan_modules("@org.springframework.boot.autoconfigure.SpringBootApplication",
                                {**factories, "app/src/main/resources/application.yml": "acme:\n  admin:\n    enabled: false\n"})
    assert apis == {}
    assert "LIBRARY_CONTROLLER_CONDITION_OFF" in issues
    apis, _ = scan_modules("@org.springframework.boot.autoconfigure.SpringBootApplication(exclude = AdminAutoConfiguration.class)",
                           factories, "import com.other.admin.AdminAutoConfiguration;")
    assert apis == {}
    apis, _ = scan_modules("@org.springframework.boot.autoconfigure.SpringBootApplication",
                           {**factories, "app/src/main/resources/application.yml":
                            "spring.autoconfigure.exclude: com.other.admin.AdminAutoConfiguration\n"})
    assert apis == {}


def test_auto_configuration_condition_reads_the_active_profile():
    # the default file switches the controller off; the active prod profile switches it back on
    factories = {"common/src/main/resources/META-INF/spring.factories":
                 "org.springframework.boot.autoconfigure.EnableAutoConfiguration=\\\n  com.other.admin.AdminAutoConfiguration\n",
                 "app/src/main/resources/application.yml":
                 "spring:\n  profiles:\n    active: prod\nacme:\n  admin:\n    enabled: false\n",
                 "app/src/main/resources/application-prod.yml": "acme:\n  admin:\n    enabled: true\n"}
    apis, issues = scan_modules("@org.springframework.boot.autoconfigure.SpringBootApplication", factories)
    assert set(apis) == {("POST", "/admin/cache/clear")}
    assert "LIBRARY_CONTROLLER_CONDITION_OFF" not in issues


def test_enable_annotation_imports_controller():
    apis, _ = scan_modules("@org.springframework.boot.autoconfigure.SpringBootApplication\n@EnableAudit",
                           imports="import com.other.audit.EnableAudit;")
    assert set(apis) == {("GET", "/audit/events")}
    assert apis[("GET", "/audit/events")]["by"] == "@Import"


def test_library_apis_pass_the_sensitive_rule_contract():
    from sade_code_worker.analysis.sensitive.pipeline import analyze as classify
    result = scan("spring-boot-starter-actuator", "spring-boot-starter-data-rest", "spring-boot-starter-security",
                  "springdoc-openapi-starter-webmvc-ui", "spring-boot-starter-web",
                  config='management.endpoints.web.exposure.include: "*"\n',
                  java={"PersonRepository": "package demo;\npublic interface PersonRepository extends "
                                            "org.springframework.data.repository.CrudRepository<Person, Long> {}\n"})
    assert len(library(result)) > 30
    bundle = {"inventory": result["code_inventory.json"], "flow": result["code_flow.json"],
              "openapi": {name.removeprefix("OpenAPI/").removesuffix(".json"): document
                          for name, document in result.items() if name.startswith("OpenAPI/")}}
    report, _ = classify(bundle, {}, "2026-11-24T00:00:00+09:00")
    assert report["status"] in {"completed", "partial"}


def test_commented_out_and_test_only_dependencies_register_nothing():
    maven = ("<project><artifactId>demo</artifactId><dependencies>"
             "<!-- <dependency><groupId>x</groupId><artifactId>spring-boot-starter-actuator</artifactId></dependency> -->"
             "<dependency><groupId>x</groupId><artifactId>springdoc-openapi-starter-webmvc-ui</artifactId>"
             "<scope>test</scope></dependency></dependencies></project>")
    files = {"pom.xml": maven, "src/main/java/demo/App.java": APP}
    result = scan_snapshot(SourceSnapshot("acme/demo", "https://github.com/acme/demo", "a" * 40, None, files), "s")
    assert not library(result)

    gradle = textwrap.dedent("""
        repositories { maven { url = uri("https://repo.example.com/maven") } }
        dependencies {
            // implementation("org.springframework.boot:spring-boot-starter-actuator")
            /* implementation("org.springdoc:springdoc-openapi-starter-webmvc-ui:2.5.0") */
            testImplementation("org.springframework.boot:spring-boot-starter-security")
        }
    """)
    assert not library(scan(build=gradle))
    kept = gradle.replace("// implementation", "implementation")
    assert ("GET", "/actuator/health") in library(scan(build=kept))


def test_error_page_excluded_on_the_application_annotation():
    app = """
        package demo;
        import org.springframework.boot.autoconfigure.web.servlet.error.ErrorMvcAutoConfiguration;
        @org.springframework.boot.autoconfigure.SpringBootApplication(exclude = ErrorMvcAutoConfiguration.class)
        public class App {}
        """
    assert library(scan("spring-boot-starter-web", java={"App": app}), "spring-boot-error") == {}


def test_a_boot2_adapter_without_its_own_http_security_keeps_form_login():
    adapter = """
        package demo;
        @org.springframework.context.annotation.Configuration
        public class Security extends org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter {}
        """
    assert {("GET", "/login"), ("POST", "/login")} <= set(
        library(scan("spring-boot-starter-security", java={"Security": adapter}), "spring-security"))


def test_a_condition_the_repository_does_not_set_keeps_the_controller_with_an_issue():
    unset = {"common/src/main/java/com/other/admin/AdminAutoConfiguration.java":
             COMMON["common/src/main/java/com/other/admin/AdminAutoConfiguration.java"].replace(", matchIfMissing = true", ""),
             IMPORTS: "com.other.admin.AdminAutoConfiguration\n"}
    apis, issues = scan_modules("@org.springframework.boot.autoconfigure.SpringBootApplication", unset)
    assert set(apis) == {("POST", "/admin/cache/clear")}
    assert "LIBRARY_CONTROLLER_CONDITION_UNKNOWN" in issues and "LIBRARY_CONTROLLER_CONDITION_OFF" not in issues


def test_a_named_and_a_star_exposure_need_the_same_library_for_prometheus():
    named = 'management.endpoints.web.exposure.include: "health,prometheus"\n'
    star = 'management.endpoints.web.exposure.include: "*"\n'
    for config in (named, star):
        without = scan("spring-boot-starter-actuator", config=config)
        assert ("GET", "/actuator/prometheus") not in library(without), config
        withit = library(scan("spring-boot-starter-actuator", "micrometer-registry-prometheus", config=config))
        requires = withit[("GET", "/actuator/prometheus")]["code"]["registration"]["requires"]
        assert (requires["file"], requires["artifact"]) == ("pom.xml", "micrometer-registry-prometheus"), config
    # named in the settings without the library: a declaration Spring does not register, said so
    assert "ACTUATOR_ENDPOINT_NOT_REGISTERED" in codes(scan("spring-boot-starter-actuator", config=named))
    assert "ACTUATOR_ENDPOINT_NOT_REGISTERED" not in codes(scan("spring-boot-starter-actuator", config=star))


def test_a_document_for_several_profiles_applies_when_any_of_them_is_active():
    config = """
        spring.profiles.active: prod
        ---
        spring.config.activate.on-profile: "!prod"
        management.endpoints.web.exposure.include: "health,env"
        ---
        spring.config.activate.on-profile: prod,staging
        management.endpoints.web.exposure.include: "health,info"
        """
    apis = library(scan("spring-boot-starter-actuator", config=config))
    assert ("GET", "/actuator/info") in apis              # prod,staging: prod is on
    assert ("GET", "/actuator/env") not in apis           # !prod: off while prod is on
