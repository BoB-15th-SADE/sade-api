"""The same program written in Java and in Kotlin gives the same result: its APIs, where personal values go (and
whether that is complete), and its external calls. Kotlin idioms (a call on the implicit `this` of an extension
function or of with(x) { .. }, a WebClient/RestClient .uri(..) of any shape) are paired with the Java they compile
to in effect."""
import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.spring_boot.kotlin_native import parse_file

BUILD = 'dependencies { implementation("org.springframework.boot:spring-boot-starter-webflux") }'
JAVA_HEAD = '''package t;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.client.RestClient;
import org.springframework.data.jpa.repository.JpaRepository;
'''
KOTLIN_HEAD = '''package t
import org.springframework.web.bind.annotation.*
import org.springframework.web.reactive.function.client.WebClient
import org.springframework.web.client.RestClient
import org.springframework.data.jpa.repository.JpaRepository
'''


def _result(language, source):
    path = "src/main/java/t/C.java" if language == "java" else "src/main/kotlin/t/C.kt"
    head = JAVA_HEAD if language == "java" else KOTLIN_HEAD
    files = {"build.gradle.kts": BUILD, path: head + source}
    artifacts = scan_snapshot(SourceSnapshot("local/demo", "https://example.invalid/demo", "a" * 40, None, files), "pair")
    apis = {}
    for api in artifacts["code_inventory.json"]["apis"]:
        if api["path"] == "/error":
            continue
        taint = api["code"]["privacy_taint"]
        apis[(api["method"], api["path"])] = (
            taint["status"],
            sorted((f["source"]["field"], f["sink"]["kind"], f["sink"].get("target"), f["sink"].get("table"))
                   for f in taint["findings"]))
    calls = sorted((edge["to"] or "", edge["http_call"]["method"], edge["http_call"]["path"] or "",
                    edge["http_call"]["library"])
                   for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "http_call")
    return apis, calls


PAIRS = {
    # fun String.normalized() = trim().lowercase(): calls on the extension's receiver
    "extension_receiver": ('''
class Req { public String email; }
class Text { static String normalized(String value) { return value.trim().toLowerCase(); } }
@RestController class C {
    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(C.class);
    @PostMapping("/x") String x(@RequestBody Req r) { log.info("e={}", Text.normalized(r.email)); return "ok"; }
}
''', '''
private val log = org.slf4j.LoggerFactory.getLogger("t")
data class Req(val email: String)
fun String.normalized(): String = trim().lowercase()
@RestController class C {
    @PostMapping("/x") fun x(@RequestBody r: Req): String { log.info("e={}", r.email.normalized()); return "ok" }
}
'''),
    # with(r) { repository.save(toMember()) }: a call on the value with hands its lambda
    "with_receiver": ('''
class Req { public String email; }
class Member { public String email; Member(String email) { this.email = email; } }
interface MemberRepository extends JpaRepository<Member, Long> {}
class Mappers { static Member toMember(Req r) { return new Member(r.email); } }
@RestController class C {
    private final MemberRepository repository;
    C(MemberRepository repository) { this.repository = repository; }
    @PostMapping("/x") String x(@RequestBody Req r) { repository.save(Mappers.toMember(r)); return "ok"; }
}
''', '''
data class Req(val email: String)
data class Member(val email: String)
interface MemberRepository : JpaRepository<Member, Long>
fun Req.toMember(): Member = Member(email = email)
@RestController class C(private val repository: MemberRepository) {
    @PostMapping("/x") fun x(@RequestBody r: Req): String { with(r) { repository.save(toMember()) }; return "ok" }
}
'''),
    # .uri(variable): the call stays, its path unknown
    "uri_variable": ('''
class Req { public String phone; }
@RestController class C {
    private final RestClient restClient;
    C(RestClient restClient) { this.restClient = restClient; }
    java.net.URI pick() { return java.net.URI.create(System.getenv("TARGET")); }
    @PostMapping("/x") String x(@RequestBody Req r) { java.net.URI uri = pick(); restClient.post().uri(uri).body(r.phone).retrieve(); return "ok"; }
}
''', '''
data class Req(val phone: String)
@RestController class C(private val restClient: RestClient) {
    fun pick(): java.net.URI = java.net.URI.create(System.getenv("TARGET"))
    @PostMapping("/x") fun x(@RequestBody r: Req): String { val uri = pick(); restClient.post().uri(uri).body(r.phone).retrieve(); return "ok" }
}
'''),
    # .uri(template, argument): the template is the path
    "uri_template": ('''
class Req { public String phone; public String id; }
@RestController class C {
    private final WebClient webClient;
    C(WebClient webClient) { this.webClient = webClient; }
    @PostMapping("/x") String x(@RequestBody Req r) { webClient.post().uri("https://notify.example.net/v1/users/{id}/sms", r.id).bodyValue(r.phone).retrieve(); return "ok"; }
}
''', '''
data class Req(val phone: String, val id: String)
@RestController class C(private val webClient: WebClient) {
    @PostMapping("/x") fun x(@RequestBody r: Req): String { webClient.post().uri("https://notify.example.net/v1/users/{id}/sms", r.id).bodyValue(r.phone).retrieve(); return "ok" }
}
'''),
    # .uri(builder function): the call stays, its path unknown
    "uri_function": ('''
class Req { public String phone; }
@RestController class C {
    private final WebClient webClient;
    C(WebClient webClient) { this.webClient = webClient; }
    @PostMapping("/x") String x(@RequestBody Req r) { webClient.post().uri(b -> b.path("/v1/sms").build()).bodyValue(r.phone).retrieve(); return "ok"; }
}
''', '''
data class Req(val phone: String)
@RestController class C(private val webClient: WebClient) {
    @PostMapping("/x") fun x(@RequestBody r: Req): String { webClient.post().uri { it.path("/v1/sms").build() }.bodyValue(r.phone).retrieve(); return "ok" }
}
'''),
    # a WebClient @Bean built with a base URL: its host
    "bean_base_url": ('''
@org.springframework.context.annotation.Configuration
class Clients { @org.springframework.context.annotation.Bean WebClient smsWebClient() { return WebClient.builder().baseUrl("https://sms.example.org").build(); } }
class Req { public String phone; }
@RestController class C {
    private final WebClient smsWebClient;
    C(WebClient smsWebClient) { this.smsWebClient = smsWebClient; }
    @PostMapping("/x") String x(@RequestBody Req r) { smsWebClient.post().uri("/send").bodyValue(r.phone).retrieve(); return "ok"; }
}
''', '''
@org.springframework.context.annotation.Configuration
class Clients { @org.springframework.context.annotation.Bean fun smsWebClient(): WebClient = WebClient.builder().baseUrl("https://sms.example.org").build() }
data class Req(val phone: String)
@RestController class C(private val smsWebClient: WebClient) {
    @PostMapping("/x") fun x(@RequestBody r: Req): String { smsWebClient.post().uri("/send").bodyValue(r.phone).retrieve(); return "ok" }
}
'''),
}


@pytest.mark.parametrize("name", sorted(PAIRS))
def test_java_and_kotlin_give_the_same_apis_flows_and_calls(name):
    java, kotlin = PAIRS[name]
    java_result, kotlin_result = _result("java", java), _result("kotlin", kotlin)
    assert java_result == kotlin_result
    apis, _ = kotlin_result
    status, findings = apis[("POST", "/x")]
    assert findings and status == "complete"                # the pair is not equal by both finding nothing


def test_the_kotlin_parser_records_where_this_changes():
    source = '''package t
fun String.f(r: Req) = with(r) { g(object : Runnable { override fun run() { h() } }) }
'''
    classes, _ = parse_file("src/main/kotlin/t/F.kt", source)
    method = next(m for c in classes for ms in c.methods.values() for m in ms if m.name == "f")
    assert method.extension_receiver == "String"
    holders = [source.encode()[holder.start_byte:holder.end_byte].decode() if holder is not None else None
               for _, _, holder in method.this_scopes]
    assert holders == ["r", None, None]                     # with(r), then the object expression and its body
