"""A Kotlin WebClient/RestClient call is kept as an external call edge whatever its .uri(..) holds, as the Java scan
keeps it: a URI the source does not give leaves the path unknown, a template gives its path, and a client built with
a base URL (in a property or a @Bean function) gives the host."""
import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

HEAD = '''package t
import org.springframework.web.bind.annotation.*
import org.springframework.web.reactive.function.client.WebClient
import org.springframework.web.client.RestClient
data class Req(val phone: String, val id: String)
'''


def _scan(body):
    files = {"build.gradle.kts": 'dependencies { implementation("org.springframework.boot:spring-boot-starter-webflux") }',
             "src/main/kotlin/t/C.kt": HEAD + body}
    artifacts = scan_snapshot(SourceSnapshot("local/demo", "https://example.invalid/demo", "a" * 40, None, files),
                              "demo")
    edges = [(edge["to"], edge["http_call"]["method"], edge["http_call"]["path"], edge["http_call"]["library"])
             for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "http_call"]
    api = next(a for a in artifacts["code_inventory.json"]["apis"] if a["path"] == "/x")
    taint = api["code"]["privacy_taint"]
    return edges, taint, {(f["source"]["field"], f["sink"]["kind"], f["sink"].get("target")) for f in taint["findings"]}


def _controller(client, call):
    return f'''@RestController
class C({client}) {{
    fun pick(): java.net.URI = java.net.URI.create(System.getenv("TARGET"))
    @PostMapping("/x") fun x(@RequestBody r: Req): String {{
        {call}
        return "ok"
    }}
}}
'''


@pytest.mark.parametrize("client, call, library", [
    ("private val restClient: RestClient", 'val uri = pick()\n        restClient.post().uri(uri).body(r.phone).retrieve()',
     "RestClient"),
    ("private val webClient: WebClient", 'webClient.post().uri { it.path("/v1/sms").build() }.bodyValue(r.phone)',
     "WebClient"),
])
def test_a_call_whose_uri_the_source_does_not_give_is_kept_with_an_unknown_path(client, call, library):
    edges, taint, sinks = _scan(_controller(client, call))
    assert edges == [(None, "POST", None, library)]
    assert ("phone", "http", None) in sinks
    assert taint["status"] == "complete", taint


@pytest.mark.parametrize("uri", [
    '"https://notify.example.net/v1/users/{id}/sms", r.id',
    '"https://notify.example.net/v1/users/${r.id}/sms"',
    '"https://notify.example.net/v1/users/$id/sms"',
])
def test_a_uri_template_gives_the_path_and_the_host(uri):
    call = f'val id = r.id\n        webClient.post().uri({uri}).bodyValue(r.phone).retrieve()'
    edges, _, sinks = _scan(_controller("private val webClient: WebClient", call))
    assert edges == [("http_https_notify_example_net", "POST", "/v1/users/{id}/sms", "WebClient")]
    assert ("phone", "http", "notify.example.net") in sinks


def test_a_template_for_the_host_leaves_the_address_unknown():
    call = 'webClient.post().uri("$base/send").bodyValue(r.phone).retrieve()'
    edges, _, _ = _scan(_controller("private val webClient: WebClient, private val base: String", call))
    assert edges == [(None, "POST", None, "WebClient")]


def test_the_base_url_of_a_web_client_bean_names_the_host():
    body = '''@org.springframework.context.annotation.Configuration
class Clients {
    @org.springframework.context.annotation.Bean
    fun smsWebClient(): WebClient = WebClient.builder().baseUrl("https://sms.example.org").build()
}
''' + _controller("private val smsWebClient: WebClient", 'smsWebClient.post().uri("/send").bodyValue(r.phone).retrieve()')
    edges, _, sinks = _scan(body)
    assert edges == [("http_https_sms_example_org", "POST", "/send", "WebClient")]
    assert ("phone", "http", "sms.example.org") in sinks


def test_two_beans_of_the_type_and_none_of_the_property_name_give_no_host():
    body = '''@org.springframework.context.annotation.Configuration
class Clients {
    @org.springframework.context.annotation.Bean fun a(): WebClient = WebClient.builder().baseUrl("https://a.example.org").build()
    @org.springframework.context.annotation.Bean fun b(): WebClient = WebClient.builder().baseUrl("https://b.example.org").build()
}
''' + _controller("private val webClient: WebClient", 'webClient.post().uri("/send").bodyValue(r.phone).retrieve()')
    edges, _, _ = _scan(body)
    assert edges == [(None, "POST", "/send", "WebClient")]


@pytest.mark.parametrize("property, call, expected", [
    ('private val client = WebClient.builder().baseUrl("https://api.example.org").build()',
     'client.post().uri("/users").bodyValue(r.phone).retrieve()',
     ("http_https_api_example_org", "POST", "/users", "WebClient")),
    ('private val client = RestClient.create("https://api.example.org")',
     'val target = "/v2/send"\n        client.post().uri(target).body(r.phone).retrieve()',
     ("http_https_api_example_org", "POST", "/v2/send", "RestClient")),
])
def test_a_client_property_built_with_a_base_url_names_the_host(property, call, expected):
    body = f'''@RestController
class C {{
    {property}
    @PostMapping("/x") fun x(@RequestBody r: Req): String {{
        {call}
        return "ok"
    }}
}}
'''
    edges, _, sinks = _scan(body)
    assert edges == [expected]
    assert ("phone", "http", "api.example.org") in sinks
