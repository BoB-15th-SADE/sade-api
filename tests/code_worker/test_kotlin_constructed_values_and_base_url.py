"""Two Kotlin shapes the Java scan already reads: a value handed to a class's constructor and read back from its
property (Box(r.email).show(), class Plain(e: String) { val email = e }), and a WebClient @Bean built with
.baseUrl(url) where url is a @Value("${key}") parameter. Each Kotlin program gives what its Java pair gives."""
import json

import pytest
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

FILES = {"build.gradle.kts": 'dependencies { implementation("org.springframework.boot:spring-boot-starter-webflux") }',
         "src/main/resources/application.yml": "sms:\n  url: https://sms.example.org\n"}

PAIRS = {
    "constructor_property": ({"src/main/java/t/C.java": '''package t;
import org.springframework.web.bind.annotation.*;
class Req { public String email; }
class Box { private final String email; Box(String email) { this.email = email; } String show() { return email; } }
class Plain { final String email; Plain(String e) { this.email = e; } }
@RestController class C {
    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(C.class);
    @PostMapping("/w") String w(@RequestBody Req r) { return new Box(r.email).show(); }
    @PostMapping("/p") String p(@RequestBody Req r) { Plain p = new Plain(r.email); log.info("e={}", p.email); return "ok"; }
}
'''}, {"src/main/kotlin/t/C.kt": '''package t
import org.springframework.web.bind.annotation.*
data class Req(val email: String)
class Box(private val email: String) { fun show(): String = email }
class Plain(e: String) { val email = e }
private val log = org.slf4j.LoggerFactory.getLogger("t")
@RestController class C {
    @PostMapping("/w") fun w(@RequestBody r: Req): String = Box(r.email).show()
    @PostMapping("/p") fun p(@RequestBody r: Req): String { val p = Plain(r.email); log.info("e={}", p.email); return "ok" }
}
'''}),
    "bean_value_base_url": ({"src/main/java/t/Cfg.java": '''package t;
import org.springframework.context.annotation.*;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.beans.factory.annotation.Value;
@Configuration class Cfg {
    @Bean WebClient smsClient(@Value("${sms.url}") String url) { return WebClient.builder().baseUrl(url).build(); }
}
''', "src/main/java/t/C.java": '''package t;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.reactive.function.client.WebClient;
class Req { public String phone; }
@RestController class C {
    private final WebClient smsClient;
    C(WebClient smsClient) { this.smsClient = smsClient; }
    @PostMapping("/a") String a(@RequestBody Req r) { smsClient.post().uri("/send").bodyValue(r.phone).retrieve(); return "ok"; }
}
'''}, {"src/main/kotlin/t/Cfg.kt": '''package t
import org.springframework.context.annotation.*
import org.springframework.web.reactive.function.client.WebClient
import org.springframework.beans.factory.annotation.Value
@Configuration class Cfg {
    @Bean fun smsClient(@Value("\\${sms.url}") url: String): WebClient = WebClient.builder().baseUrl(url).build()
}
''', "src/main/kotlin/t/C.kt": '''package t
import org.springframework.web.bind.annotation.*
import org.springframework.web.reactive.function.client.WebClient
data class Req(val phone: String)
@RestController class C(private val smsClient: WebClient) {
    @PostMapping("/a") fun a(@RequestBody r: Req): String { smsClient.post().uri("/send").bodyValue(r.phone).retrieve(); return "ok" }
}
'''}),
}


def _result(files):
    artifacts = scan_snapshot(SourceSnapshot("local/demo", "https://example.invalid/demo", "a" * 40, None,
                                             {**FILES, **files}), "pair")
    apis = {}
    for api in artifacts["code_inventory.json"]["apis"]:
        taint = api["code"]["privacy_taint"]
        apis[api["path"]] = (taint["status"], sorted((f["source"]["field"], f["sink"]["kind"], f["sink"].get("target"))
                                                     for f in taint["findings"]))
    calls = sorted((edge["to"] or "", edge["resolution"], json.dumps(edge["http_call"], sort_keys=True))
                   for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "http_call")
    return apis, calls


@pytest.mark.parametrize("name", sorted(PAIRS))
def test_java_and_kotlin_give_the_same_result(name):
    java, kotlin = PAIRS[name]
    java_result, kotlin_result = _result(java), _result(kotlin)
    assert java_result == kotlin_result
    apis, calls = kotlin_result
    assert all(status == "complete" and findings for status, findings in apis.values())


def test_the_bean_base_url_is_read_from_the_configuration():
    apis, calls = _result(PAIRS["bean_value_base_url"][1])
    assert calls == [("http_https_sms_example_org", "resolved",
                      json.dumps({"library": "WebClient", "method": "POST", "path": "/send"}, sort_keys=True))]
    assert apis["/a"] == ("complete", [("phone", "http", "sms.example.org")])


def test_a_member_never_given_a_request_value_gets_no_flow():
    source = '''package t
import org.springframework.web.bind.annotation.*
data class Req(val email: String)
class Box(private val email: String) { val other: String = "x"; fun show(): String = other }
@RestController class C {
    @PostMapping("/w") fun w(@RequestBody r: Req): String = Box(r.email).show()
}
'''
    apis, _ = _result({"src/main/kotlin/t/C.kt": source})
    # other holds no request value, so no flow is made up. The status stays partial as it was before this change
    # (Java says complete): a member read with no value known for it is still marked unresolved in Kotlin.
    assert apis["/w"] == ("partial", [])
