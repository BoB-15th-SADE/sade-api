"""JDK HttpClient requests are linked to their send sites."""

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def _scan(source, extra=None):
    files = {"app/src/main/java/x/C.java": "package x;\n" + source, **(extra or {})}
    return scan_snapshot(SourceSnapshot("example/repo", "https://github.com/example/repo",
                                        "a" * 40, None, files), "jdk-http")


def _calls(artifacts):
    flow = artifacts["code_flow.json"]
    return flow, [edge for edge in flow["edges"] if edge["kind"] == "http_call"]


def test_inline_jdk_request_uses_send_and_default_get():
    flow, calls = _calls(_scan('''import java.net.URI;
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        @RestController class C {
          private HttpClient client;
          @GetMapping("/start") String start() throws Exception {
            client.send(HttpRequest.newBuilder(URI.create("https://example.com/items"))
                .build(), HttpResponse.BodyHandlers.ofString());
            return "ok";
          }
        }'''))
    assert len(calls) == 1
    assert calls[0]["entry_api"] == {"method": "GET", "path": "/start"}
    assert calls[0]["http_call"] == {"method": "GET", "path": "/items",
                                     "library": "java.net.http.HttpClient"}
    assert flow["nodes"][calls[0]["to"]]["host"] == "example.com"


def test_local_client_request_and_builder_are_traced_at_send_async():
    flow, calls = _calls(_scan('''import java.net.URI;
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        @RestController class C {
          @PostMapping("/start") void start() {
            HttpClient client = HttpClient.newHttpClient();
            HttpRequest.Builder builder = HttpRequest.newBuilder();
            builder.uri(URI.create("https://api.example.com/v1/messages"));
            builder.POST(HttpRequest.BodyPublishers.noBody());
            HttpRequest request = builder.build();
            client.sendAsync(request, HttpResponse.BodyHandlers.ofString());
          }
        }'''))
    assert len(calls) == 1
    assert calls[0]["http_call"]["method"] == "POST"
    assert calls[0]["http_call"]["path"] == "/v1/messages"
    assert flow["nodes"][calls[0]["to"]]["host"] == "api.example.com"


def test_later_chained_builder_post_is_traced_at_send():
    _, calls = _calls(_scan('''import java.net.URI;
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        class C {
          private HttpClient client;
          void run() throws Exception {
            HttpRequest.Builder builder = HttpRequest.newBuilder();
            builder.uri(URI.create("https://example.com/items"))
                .POST(HttpRequest.BodyPublishers.noBody());
            client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
          }
        }'''))
    assert len(calls) == 1
    assert calls[0]["http_call"]["method"] == "POST"
    assert calls[0]["http_call"]["path"] == "/items"


def test_copy_mutation_does_not_change_original_builder():
    flow, calls = _calls(_scan('''import java.net.URI;
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        class C {
          private HttpClient client;
          void run() throws Exception {
            HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create("https://original.example/a"));
            builder.copy().uri(URI.create("https://copy.example/b"))
                .POST(HttpRequest.BodyPublishers.noBody());
            client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
          }
        }'''))
    assert len(calls) == 1
    assert calls[0]["http_call"]["method"] == "GET"
    assert calls[0]["http_call"]["path"] == "/a"
    assert flow["nodes"][calls[0]["to"]]["host"] == "original.example"


def test_built_request_method_getter_does_not_change_builder():
    _, calls = _calls(_scan('''import java.net.URI;
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        class C {
          private HttpClient client;
          void run() throws Exception {
            HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create("https://example.com/a"));
            builder.build().method();
            client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
          }
        }'''))
    assert len(calls) == 1
    assert calls[0]["http_call"]["method"] == "GET"
    assert calls[0]["http_call"]["path"] == "/a"


def test_request_assigned_after_declaration_and_custom_method_are_traced():
    _, calls = _calls(_scan('''import java.net.URI;
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        class C {
          void run() throws Exception {
            HttpRequest request;
            request = HttpRequest.newBuilder(URI.create("https://example.com/items"))
                .method("PATCH", HttpRequest.BodyPublishers.noBody()).build();
            HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
          }
        }'''))
    assert len(calls) == 1
    assert calls[0]["http_call"]["method"] == "PATCH"
    assert calls[0]["http_call"]["path"] == "/items"


def test_local_uri_variable_is_resolved():
    _, calls = _calls(_scan('''import java.net.URI;
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        class C {
          private HttpClient client;
          void run() throws Exception {
            URI target = URI.create("https://example.com/items");
            client.send(HttpRequest.newBuilder().uri(target).build(),
                HttpResponse.BodyHandlers.ofString());
          }
        }'''))
    assert len(calls) == 1
    assert calls[0]["http_call"]["path"] == "/items"


def test_local_string_url_is_resolved():
    _, calls = _calls(_scan('''import java.net.URI;
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        class C {
          private HttpClient client;
          void run() throws Exception {
            String target = "https://example.com/from-string";
            client.send(HttpRequest.newBuilder().uri(URI.create(target)).build(),
                HttpResponse.BodyHandlers.ofString());
          }
        }'''))
    assert len(calls) == 1
    assert calls[0]["http_call"]["path"] == "/from-string"


def test_single_return_local_uri_helper_is_resolved():
    _, calls = _calls(_scan('''import java.net.URI;
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        class C {
          private HttpClient client;
          URI endpoint() { return URI.create("https://example.com/from-helper"); }
          void run() throws Exception {
            client.send(HttpRequest.newBuilder().uri(endpoint()).build(),
                HttpResponse.BodyHandlers.ofString());
          }
        }'''))
    assert len(calls) == 1
    assert calls[0]["http_call"]["path"] == "/from-helper"


def test_value_property_resolves_jdk_destination():
    flow, calls = _calls(_scan('''import java.net.URI;
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        class C {
          @Value("${remote.base-url}") private String remote;
          private HttpClient client;
          void run() throws Exception {
            client.send(HttpRequest.newBuilder().uri(URI.create(remote)).build(),
                HttpResponse.BodyHandlers.ofString());
          }
        }''', {"app/src/main/resources/application.properties":
                "remote.base-url=https://external.example/v1/query\n"}))
    assert len(calls) == 1
    assert calls[0]["http_call"]["path"] == "/v1/query"
    assert flow["nodes"][calls[0]["to"]]["host"] == "external.example"


def test_copying_existing_request_does_not_assume_get_or_uri():
    _, calls = _calls(_scan('''import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        class C {
          private HttpClient client;
          void run(HttpRequest original) throws Exception {
            client.send(HttpRequest.newBuilder(original, (name, value) -> true).build(),
                HttpResponse.BodyHandlers.ofString());
          }
        }'''))
    assert len(calls) == 1
    assert calls[0]["http_call"]["method"] is None
    assert calls[0]["to"] is None


def test_builder_reuse_uses_state_at_each_build():
    _, calls = _calls(_scan('''import java.net.URI;
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        class C {
          private HttpClient client;
          void run() throws Exception {
            HttpRequest.Builder builder = HttpRequest.newBuilder();
            builder.uri(URI.create("https://example.com/first"));
            client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
            builder.uri(URI.create("https://example.com/second"));
            builder.POST(HttpRequest.BodyPublishers.noBody());
            client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
          }
        }'''))
    assert [(call["http_call"]["method"], call["http_call"]["path"]) for call in calls] == [
        ("GET", "/first"), ("POST", "/second")]


def test_dynamic_query_preserves_constant_host_and_path():
    flow, calls = _calls(_scan('''import java.net.URI;
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        class C {
          static final String SITE = "http://whois.example.com/ipJson.jsp";
          private static final HttpClient CLIENT = HttpClient.newHttpClient();
          void lookup(String ip) throws Exception {
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(SITE + "?ip=" + ip + "&json=true")).GET().build();
            CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
          }
        }'''))
    assert len(calls) == 1
    assert calls[0]["http_call"]["path"] == "/ipJson.jsp"
    assert flow["nodes"][calls[0]["to"]]["host"] == "whois.example.com"
    assert "entry_api" not in calls[0]


def test_dynamic_hostname_does_not_create_confirmed_endpoint():
    flow, calls = _calls(_scan('''import java.net.URI;
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        class C {
          private HttpClient client;
          void run(String tenant) throws Exception {
            client.send(HttpRequest.newBuilder()
                .uri(URI.create("https://api." + tenant + ".example/v1"))
                .build(), HttpResponse.BodyHandlers.ofString());
          }
        }'''))
    assert len(calls) == 1
    assert calls[0]["to"] is None
    assert calls[0]["resolution"] == "unresolved"
    assert not [node for node in flow["nodes"].values() if node["kind"] == "http_endpoint"]


def test_unresolved_helper_url_keeps_confirmed_post():
    _, calls = _calls(_scan('''import java.net.URI;
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        @RestController class C {
          private HttpClient client;
          @PostMapping("/start") void start(String base) throws Exception {
            HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(helper(base)))
                .POST(HttpRequest.BodyPublishers.noBody());
            client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
          }
          String helper(String base) { return base + "/v1/messages"; }
        }'''))
    assert len(calls) == 1
    assert calls[0]["resolution"] == "unresolved"
    assert calls[0]["to"] is None
    assert calls[0]["http_call"]["method"] == "POST"
    assert calls[0]["http_call"]["path"] is None
    assert "URI unresolved" in calls[0]["target_hint"]


def test_jdk_request_field_without_visible_builder_is_kept_unresolved():
    _, calls = _calls(_scan('''import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        class C {
          private HttpClient client;
          private HttpRequest.Builder builder;
          void run() throws Exception {
            client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
          }
        }'''))
    assert len(calls) == 1
    assert calls[0]["resolution"] == "unresolved"
    assert calls[0]["http_call"]["method"] is None


def test_untransmitted_builder_and_non_jdk_send_are_ignored():
    _, calls = _calls(_scan('''import java.net.URI;
        import java.net.http.HttpRequest;
        class C {
          private SseEmitter emitter;
          void run() {
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("https://example.com/unused")).build();
            emitter.send(request);
          }
        }'''))
    assert calls == []


def test_conditional_builder_uri_is_not_chosen_as_certain():
    _, calls = _calls(_scan('''import java.net.URI;
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        class C {
          private HttpClient client;
          void run(boolean useA) throws Exception {
            HttpRequest.Builder builder = HttpRequest.newBuilder();
            if (useA) builder.uri(URI.create("https://a.example.com/a"));
            else builder.uri(URI.create("https://b.example.com/b"));
            client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
          }
        }'''))
    assert len(calls) == 1
    assert calls[0]["to"] is None
    assert calls[0]["http_call"]["method"] == "GET"
