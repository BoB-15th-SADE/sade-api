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
    # a mapper bean builds the response DTO; the controller wraps it in a ResponseEntity made with its constructor
    "response_entity_constructor": ('''
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
class SignupRequest { public String email; }
@jakarta.persistence.Entity class Member { @jakarta.persistence.Id public Long id; public String email; Member(String email) { this.email = email; } }
class MemberDto { public final String email; MemberDto(String email) { this.email = email; } }
interface MemberRepository extends JpaRepository<Member, Long> {}
@org.springframework.stereotype.Component class MemberMapper { MemberDto toDto(Member m) { return new MemberDto(m.email); } }
@org.springframework.stereotype.Service class MemberService {
    private final MemberRepository repository;
    private final MemberMapper mapper;
    MemberService(MemberRepository repository, MemberMapper mapper) { this.repository = repository; this.mapper = mapper; }
    MemberDto create(SignupRequest r) { Member m = new Member(r.email); repository.save(m); return mapper.toDto(m); }
}
@RestController class C {
    private final MemberService service;
    C(MemberService service) { this.service = service; }
    @PostMapping("/x") ResponseEntity<MemberDto> x(@RequestBody SignupRequest r) { MemberDto dto = service.create(r); return new ResponseEntity<>(dto, HttpStatus.OK); }
}
''', '''
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
data class SignupRequest(val email: String)
@jakarta.persistence.Entity data class Member(@jakarta.persistence.Id var id: Long? = null, var email: String = "")
data class MemberDto(val email: String)
interface MemberRepository : JpaRepository<Member, Long>
@org.springframework.stereotype.Component class MemberMapper { fun toDto(m: Member): MemberDto = MemberDto(email = m.email) }
@org.springframework.stereotype.Service class MemberService(private val repository: MemberRepository, private val mapper: MemberMapper) {
    fun create(r: SignupRequest): MemberDto { val m = Member(email = r.email); repository.save(m); return mapper.toDto(m) }
}
@RestController class C(private val service: MemberService) {
    @PostMapping("/x")
    fun x(@RequestBody r: SignupRequest): ResponseEntity<MemberDto> {
        val dto = service.create(r)
        return ResponseEntity(dto, HttpStatus.OK)
    }
}
'''),
    # a RestTemplate made in place, in a static helper / an object: an outbound call like an injected one
    "rest_template_made_in_place": ('''
import org.springframework.web.client.RestTemplate;
class ResetRequest { public String email; }
class AuditClient {
    static void notifyReset(String email) { new RestTemplate().postForObject("https://hooks.example.net/v1/reset", java.util.Map.of("email", email), String.class); }
}
@RestController class C {
    @PostMapping("/x") String x(@RequestBody ResetRequest r) { AuditClient.notifyReset(r.email); return "ok"; }
}
''', '''
import org.springframework.web.client.RestTemplate
data class ResetRequest(val email: String)
object AuditClient {
    fun notifyReset(email: String) { RestTemplate().postForObject("https://hooks.example.net/v1/reset", mapOf("email" to email), String::class.java) }
}
@RestController class C {
    @PostMapping("/x") fun x(@RequestBody r: ResetRequest): String { AuditClient.notifyReset(r.email); return "ok" }
}
'''),
    # RestClient.create(base) used in place
    "rest_client_made_in_place": ('''
class ResetRequest { public String email; }
@RestController class C {
    @PostMapping("/x") String x(@RequestBody ResetRequest r) { RestClient.create("https://hooks.example.net").post().uri("/v1/reset").body(r.email).retrieve(); return "ok"; }
}
''', '''
data class ResetRequest(val email: String)
@RestController class C {
    @PostMapping("/x") fun x(@RequestBody r: ResetRequest): String { RestClient.create("https://hooks.example.net").post().uri("/v1/reset").body(r.email).retrieve(); return "ok" }
}
'''),
    # a lookup by the value (derived finder, exists check) reads the table: only the log is a sink
    "lookup_is_not_a_write": ('''
class LoginRequest { public String email; }
@jakarta.persistence.Entity class Member { @jakarta.persistence.Id public Long id; public String email; }
interface MemberRepository extends JpaRepository<Member, Long> { Member findByEmail(String email); boolean existsByEmail(String email); }
@RestController class C {
    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(C.class);
    private final MemberRepository repository;
    C(MemberRepository repository) { this.repository = repository; }
    @PostMapping("/x") String x(@RequestBody LoginRequest r) {
        Member m = repository.findByEmail(r.email);
        if (repository.existsByEmail(r.email)) { log.info("login {}", r.email); }
        return "ok";
    }
}
''', '''
data class LoginRequest(val email: String)
@jakarta.persistence.Entity data class Member(@jakarta.persistence.Id var id: Long? = null, var email: String = "")
interface MemberRepository : JpaRepository<Member, Long> {
    fun findByEmail(email: String): Member?
    fun existsByEmail(email: String): Boolean
}
@RestController class C(private val repository: MemberRepository) {
    private val log = org.slf4j.LoggerFactory.getLogger(C::class.java)
    @PostMapping("/x") fun x(@RequestBody r: LoginRequest): String {
        val m = repository.findByEmail(r.email)
        if (repository.existsByEmail(r.email)) { log.info("login {}", r.email) }
        return "ok"
    }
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


@pytest.mark.parametrize("name, kinds", [("response_entity_constructor", {"database", "response"}),
                                         ("rest_template_made_in_place", {"http"}),
                                         ("rest_client_made_in_place", {"http"}),
                                         ("lookup_is_not_a_write", {"log"})])
def test_each_language_reports_the_sinks_of_the_pair(name, kinds):
    for language, source in zip(("java", "kotlin"), PAIRS[name]):
        apis, calls = _result(language, source)
        _, findings = apis[("POST", "/x")]
        assert {kind for _, kind, _, _ in findings} == kinds, (language, findings)
        if "http" in kinds:
            assert [(target, method, path) for target, method, path, _ in calls] == \
                [("http_https_hooks_example_net", "POST", "/v1/reset")], (language, calls)
