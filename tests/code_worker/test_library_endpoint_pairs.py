"""APIs a library registers, read from Java and from Kotlin: the same program gives the same library APIs.

Spring Security's form login and logout switched off in Java (method reference, lambda) and in Kotlin (a trailing
lambda with `it`, a named parameter, the Kotlin DSL), for Spring MVC's HttpSecurity and WebFlux's ServerHttpSecurity."""
import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

MVC = ('dependencies { implementation("org.springframework.boot:spring-boot-starter-web"); '
       'implementation("org.springframework.boot:spring-boot-starter-security") }')
FLUX = ('dependencies { implementation("org.springframework.boot:spring-boot-starter-webflux"); '
        'implementation("org.springframework.boot:spring-boot-starter-security") }')
JAVA_APP = ("package t;\nimport org.springframework.boot.autoconfigure.SpringBootApplication;\n"
            "@SpringBootApplication public class App {}\n")
KOTLIN_APP = "package t\nimport org.springframework.boot.autoconfigure.SpringBootApplication\n@SpringBootApplication class App\n"
JAVA_SEC = '''package t;
import org.springframework.context.annotation.*;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.web.server.ServerHttpSecurity;
@Configuration public class Sec {
    @Bean Object chain(%s http) throws Exception {
        return http%s.build();
    }
}
'''
KOTLIN_SEC = '''package t
import org.springframework.context.annotation.*
import org.springframework.security.config.Customizer
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.web.server.ServerHttpSecurity
@Configuration class Sec {
    @Bean fun chain(http: %s) = http%s.build()
}
'''
KOTLIN_DSL = '''package t
import org.springframework.context.annotation.*
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.invoke
import org.springframework.security.config.web.server.ServerHttpSecurity
import org.springframework.security.config.web.server.invoke
@Configuration class Sec {
    @Bean fun chain(http: %s) = http {
%s
    }
}
'''
LOGIN = {("GET", "/login"), ("POST", "/login"), ("GET", "/logout"), ("POST", "/logout")}
STACKS = pytest.mark.parametrize("http,build", [("HttpSecurity", MVC), ("ServerHttpSecurity", FLUX)], ids=["mvc", "webflux"])


def _security(language: str, build: str, http: str, chain: str, dsl: bool = False) -> set[tuple[str, str]]:
    if language == "java":
        files = {"src/main/java/t/App.java": JAVA_APP, "src/main/java/t/Sec.java": JAVA_SEC % (http, chain)}
    else:
        source = (KOTLIN_DSL if dsl else KOTLIN_SEC) % (http, chain)
        files = {"src/main/kotlin/t/App.kt": KOTLIN_APP, "src/main/kotlin/t/Sec.kt": source}
    snapshot = SourceSnapshot("local/demo", "https://example.invalid/demo", "a" * 40, None, {"build.gradle.kts": build, **files})
    artifacts = scan_snapshot(snapshot, "pair")
    return {(api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]
            if (api["code"].get("registration") or {}).get("kind") == "library-generated"
            and api["code"]["registration"]["library"] == "spring-security"}


# (Java chain, Kotlin chain, whether the Kotlin chain is the DSL, the APIs both must give)
SECURITY_PAIRS = {
    "both_off_lambda": (".formLogin(f -> f.disable()).logout(l -> l.disable())",
                        ".formLogin { it.disable() }.logout { it.disable() }", False, set()),
    "both_off_named_parameter": (".formLogin(f -> f.disable()).logout(l -> l.disable())",
                                 ".formLogin { f -> f.disable() }\n        .logout { l -> l.disable() }", False, set()),
    "both_off_method_reference": (".formLogin(AbstractHttpConfigurer::disable).logout(AbstractHttpConfigurer::disable)",
                                  ".formLogin { disable() }\n        .logout { disable() }", False, set()),
    "both_off_kotlin_dsl": (".formLogin(f -> f.disable()).logout(l -> l.disable())",
                            "        formLogin { disable() }\n        logout { disable() }\n        httpBasic { }", True, set()),
    "form_off_logout_on": (".formLogin(f -> f.disable()).httpBasic(Customizer.withDefaults())",
                           ".formLogin { it.disable() }.httpBasic(Customizer.withDefaults())", False, {("POST", "/logout")}),
    "form_on": (".formLogin(Customizer.withDefaults())", "        formLogin { }", True, LOGIN),
}


@STACKS
@pytest.mark.parametrize("case", sorted(SECURITY_PAIRS))
def test_security_switches_read_the_same_in_java_and_kotlin(case, http, build):
    java_chain, kotlin_chain, dsl, expected = SECURITY_PAIRS[case]
    java = _security("java", build, http, java_chain)
    kotlin = _security("kotlin", build, http, kotlin_chain, dsl)
    assert java == kotlin == expected


@STACKS
def test_issue_116_java_block_lambda_disable_is_not_read_yet(http, build):
    # Issue #116: a Java block lambda, formLogin((f) -> { f.disable(); }), still counts as form login on (a known
    # false positive left for that issue). When #116 is fixed this test should expect set() for the form login.
    java = _security("java", build, http, ".formLogin((f) -> { f.disable(); }).logout(l -> l.disable())")
    assert java == {("GET", "/login"), ("POST", "/login")}
