"""Spring Security's /login and /logout follow what the chain registers: form login only when a chain calls formLogin
(or Boot's default chain runs), the generated page only without a custom loginPage, logout unless turned off, and
GET /logout from the logout filter when a servlet chain turns CSRF off."""
import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts

MVC = ('dependencies { implementation("org.springframework.boot:spring-boot-starter-web"); '
       'implementation("org.springframework.boot:spring-boot-starter-security") }')
FLUX = ('dependencies { implementation("org.springframework.boot:spring-boot-starter-webflux"); '
        'implementation("org.springframework.boot:spring-boot-starter-security") }')
JAVA_APP = ("package shop;\nimport org.springframework.boot.autoconfigure.SpringBootApplication;\n"
            "@SpringBootApplication public class ShopApi {}\n")
KOTLIN_APP = "package shop\nimport org.springframework.boot.autoconfigure.SpringBootApplication\n@SpringBootApplication class ShopApi\n"
JAVA_CHAIN = '''package shop;
import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
@Configuration public class ShopSecurity {
    @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
        return http%s.build();
    }
}
'''
KOTLIN_CHAIN = '''package shop
import org.springframework.context.annotation.*
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.invoke
import org.springframework.security.web.SecurityFilterChain
@Configuration class ShopSecurity {
    @Bean fun chain(http: HttpSecurity): SecurityFilterChain {
%s
        return http.build()
    }
}
'''
LOGIN = {("GET", "/login"), ("POST", "/login"), ("POST", "/logout"), ("GET", "/logout")}


def scan(files: dict[str, str], build: str = MVC) -> dict:
    snapshot = SourceSnapshot("local/shop-api", "https://example.invalid/shop-api", "a" * 40, None,
                              {"build.gradle.kts": build, **files})
    return scan_snapshot(snapshot, "shop-login")


def security(result: dict) -> dict[tuple[str, str], dict]:
    return {(api["method"], api["path"]): api for api in result["code_inventory.json"]["apis"]
            if (api["code"].get("registration") or {}).get("library") == "spring-security"}


def java(chain: str) -> set[tuple[str, str]]:
    return set(security(scan({"src/main/java/shop/ShopApi.java": JAVA_APP,
                              "src/main/java/shop/ShopSecurity.java": JAVA_CHAIN % chain})))


def kotlin(body: str) -> set[tuple[str, str]]:
    return set(security(scan({"src/main/kotlin/shop/ShopApi.kt": KOTLIN_APP,
                              "src/main/kotlin/shop/ShopSecurity.kt": KOTLIN_CHAIN % body})))


@pytest.mark.parametrize("chain", [
    ".formLogin(AbstractHttpConfigurer::disable)",
    ".formLogin(form -> form.disable())",
    ".formLogin((FormLoginConfigurer<HttpSecurity> form) -> { form.disable(); })",
    ".formLogin().disable().and()",
    ".httpBasic(Customizer.withDefaults())",
    ".oauth2ResourceServer(o -> o.jwt(Customizer.withDefaults()))",
    "\n            // .formLogin()\n            .httpBasic(Customizer.withDefaults())",
], ids=["method-reference", "lambda", "typed-block-lambda", "old-style", "basic-only", "jwt-only", "commented-out"])
def test_java_chain_without_form_login_has_no_login(chain):
    assert java(chain) == {("POST", "/logout")}


@pytest.mark.parametrize("body", [
    "        http.formLogin { it.disable() }",
    "        http.formLogin { form: FormLoginConfigurer<HttpSecurity?> -> form.disable() }",
    "        http { formLogin { disable() }\n            httpBasic { } }",
    "        http.httpBasic { }",
], ids=["it", "typed-parameter", "kotlin-dsl", "basic-only"])
def test_kotlin_chain_without_form_login_has_no_login(body):
    assert kotlin(body) == {("POST", "/logout")}


def test_stateless_chain_with_csrf_off_logs_out_on_get_too():
    # a helper outside the @Configuration class builds the chain (typed Kotlin lambda parameters)
    helper = '''package shop
import org.springframework.security.config.annotation.web.builders.HttpSecurity
class ShopChainDefaults {
    fun apply(http: HttpSecurity): HttpSecurity = http
        .csrf { csrf: CsrfConfigurer<HttpSecurity?> -> csrf.disable() }
        .httpBasic { basic: HttpBasicConfigurer<HttpSecurity?> -> basic.disable() }
        .formLogin { form: FormLoginConfigurer<HttpSecurity?> -> form.disable() }
        .sessionManagement { it.sessionCreationPolicy(SessionCreationPolicy.STATELESS) }
}
'''
    apis = security(scan({"src/main/kotlin/shop/ShopApi.kt": KOTLIN_APP, "src/main/kotlin/shop/ShopChainDefaults.kt": helper,
                          "src/main/kotlin/shop/ShopSecurity.kt": KOTLIN_CHAIN % "        ShopChainDefaults().apply(http)"}))
    assert set(apis) == {("POST", "/logout"), ("GET", "/logout")}
    assert apis["GET", "/logout"]["code"]["handler"] == "spring-security:logout"
    assert apis["GET", "/logout"]["code"]["registration"]["csrf"] == "disabled"


def test_form_login_on_old_and_new_style():
    assert java(".authorizeRequests().anyRequest().authenticated().and().formLogin().and()") == LOGIN
    assert java(".formLogin(Customizer.withDefaults())") == LOGIN
    assert kotlin("        http { formLogin { } }") == LOGIN


def test_custom_login_page_keeps_only_the_processing_url():
    assert java(".formLogin(form -> form.loginPage(\"/signin\"))") == {("POST", "/signin"), ("POST", "/logout")}
    assert kotlin("        http.formLogin { it.loginPage(\"/signin\") }") == {("POST", "/signin"), ("POST", "/logout")}
    assert kotlin("        http { formLogin { loginPage = \"/signin\" } }") == {("POST", "/signin"), ("POST", "/logout")}
    assert java(".formLogin(form -> form.loginPage(\"/signin\").loginProcessingUrl(\"/auth\"))") == {
        ("POST", "/auth"), ("POST", "/logout")}


def test_oauth2_login_only_has_the_generated_page_but_no_form_post():
    apis = java(".oauth2Login(Customizer.withDefaults())")
    assert {("GET", "/login"), ("POST", "/logout"), ("GET", "/logout")} <= apis
    assert ("POST", "/login") not in apis


def test_logout_off_and_custom_logout_url():
    assert java(".formLogin(Customizer.withDefaults()).logout().disable()") == {("GET", "/login"), ("POST", "/login")}
    assert kotlin("        http { httpBasic { }\n            logout { disable() } }") == set()
    assert kotlin("        http { logout { logoutUrl = \"/signout\" } }") == {("POST", "/signout")}
    assert java(".logout(l -> l.logoutUrl(\"/signout\")).csrf(c -> c.disable())") == {("POST", "/signout"), ("GET", "/signout")}


def test_one_chain_with_form_login_is_enough():
    two = JAVA_CHAIN.replace("@Bean SecurityFilterChain chain", '''@Bean @Order(1) SecurityFilterChain api(HttpSecurity http) throws Exception {
        return http.securityMatcher("/api/**").formLogin(AbstractHttpConfigurer::disable).build();
    }
    @Bean SecurityFilterChain chain''') % ".formLogin(Customizer.withDefaults())"
    assert set(security(scan({"src/main/java/shop/ShopApi.java": JAVA_APP, "src/main/java/shop/ShopSecurity.java": two}))) == LOGIN


def test_no_chain_keeps_boot_default_and_an_unread_configuration_marks_it_uncertain():
    assert set(security(scan({"src/main/java/shop/ShopApi.java": JAVA_APP}))) == LOGIN
    marker = "package shop;\n@org.springframework.security.config.annotation.web.configuration.EnableWebSecurity\npublic class ShopWeb {}\n"
    result = scan({"src/main/java/shop/ShopApi.java": JAVA_APP, "src/main/java/shop/ShopWeb.java": marker})
    validate_artifacts(result)
    apis = security(result)
    assert set(apis) == LOGIN
    assert all("ShopWeb.java" in api["code"]["registration"]["uncertain"] for api in apis.values())
    assert "SECURITY_CHAIN_UNREAD" in {i["code"] for i in result["code_inventory.json"]["scan"]["issues"]}


def test_resource_server_adapter_replaces_the_default_chain():
    resource = '''package shop;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.config.annotation.web.configuration.EnableResourceServer;
import org.springframework.security.oauth2.config.annotation.web.configuration.ResourceServerConfigurerAdapter;
@Configuration @EnableResourceServer
public class ShopResources extends ResourceServerConfigurerAdapter {}
'''
    apis = security(scan({"src/main/java/shop/ShopApi.java": JAVA_APP, "src/main/java/shop/ShopResources.java": resource}))
    assert set(apis) == {("POST", "/logout"), ("GET", "/logout")}       # its chain turns CSRF off
    assert "uncertain" not in apis["POST", "/logout"]["code"]["registration"]


def test_webflux_logout_stays_post_and_custom_login_page():
    chain = '''package shop
import org.springframework.context.annotation.*
import org.springframework.security.config.web.server.ServerHttpSecurity
import org.springframework.security.config.web.server.invoke
@Configuration class ShopSecurity {
    @Bean fun chain(http: ServerHttpSecurity) = http {
%s
    }
}
'''
    def flux(body: str) -> set[tuple[str, str]]:
        return set(security(scan({"src/main/kotlin/shop/ShopApi.kt": KOTLIN_APP,
                                  "src/main/kotlin/shop/ShopSecurity.kt": chain % body}, build=FLUX)))
    assert flux("        csrf { disable() }\n        httpBasic { }") == {("POST", "/logout")}
    assert flux("        formLogin { loginPage = \"/signin\" }") == {("POST", "/signin"), ("POST", "/logout")}
    assert flux("        formLogin { disable() }\n        logout { disable() }") == set()
    assert set(security(scan({"src/main/kotlin/shop/ShopApi.kt": KOTLIN_APP}, build=FLUX))) == LOGIN
