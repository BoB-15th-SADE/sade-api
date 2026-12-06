"""Error responses that come from exceptions (an exception class with @ResponseStatus, an @ExceptionHandler, a
ResponseStatusException) and the consumes/produces media types: the Kotlin program gives what the Java one gives."""
import json

import pytest
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

BUILD = 'dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }'

JAVA = {
    "src/main/java/t/NotFound.java": '''package t;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;
@ResponseStatus(HttpStatus.NOT_FOUND)
public class NotFound extends RuntimeException { public NotFound(String m) { super(m); } }
''',
    "src/main/java/t/Denied.java": "package t;\npublic class Denied extends RuntimeException {}\n",
    "src/main/java/t/Busy.java": "package t;\npublic class Busy extends RuntimeException {}\n",
    "src/main/java/t/Advice.java": '''package t;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
@RestControllerAdvice
class Advice {
    @ExceptionHandler(Denied.class) @ResponseStatus(HttpStatus.FORBIDDEN) String denied(Denied e) { return "no"; }
    @ExceptionHandler({Busy.class}) @ResponseStatus(HttpStatus.SERVICE_UNAVAILABLE) void busy() { }
}
''',
    "src/main/java/t/S.java": '''package t;
@org.springframework.stereotype.Service class S {
    void check() { throw new Denied(); }
    void load() { throw new Busy(); }
}
''',
    "src/main/java/t/C.java": '''package t;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import static org.springframework.http.MediaType.TEXT_PLAIN_VALUE;
class Req { public String email; }
@RestController class C {
    private final S s; C(S s) { this.s = s; }
    @GetMapping("/a/{id}") String a(@PathVariable String id) { if (id.isEmpty()) throw new NotFound("x"); return "ok"; }
    @GetMapping("/b") String b() { s.check(); return "ok"; }
    @GetMapping("/caught") String caught() { try { s.check(); } catch (Denied e) { return "later"; } return "ok"; }
    @GetMapping("/local") String local() { try { throw new NotFound("x"); } catch (RuntimeException e) { return "x"; } }
    @GetMapping("/rse") String rse() { throw new ResponseStatusException(HttpStatus.CONFLICT, "busy"); }
    @GetMapping("/rse-code") String rseCode() { throw new ResponseStatusException(HttpStatusCode.valueOf(418)); }
    @GetMapping("/held") String held() { NotFound e = new NotFound("x"); throw e; }
    @GetMapping("/advice-void") String adviceVoid() { s.load(); return "ok"; }
    @PostMapping(value = "/c", consumes = MediaType.APPLICATION_JSON_VALUE, produces = TEXT_PLAIN_VALUE)
    String c(@RequestBody Req r) { return "ok"; }
    @PostMapping(value = "/d", consumes = {"application/xml", "text/plain"}) String d(@RequestBody String r) { return "ok"; }
}
''',
}

KOTLIN = {
    "src/main/kotlin/t/NotFound.kt": '''package t
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.ResponseStatus
@ResponseStatus(HttpStatus.NOT_FOUND)
class NotFound(m: String) : RuntimeException(m)
''',
    "src/main/kotlin/t/Denied.kt": "package t\nclass Denied : RuntimeException()\nclass Busy : RuntimeException()\n",
    "src/main/kotlin/t/Advice.kt": '''package t
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
@RestControllerAdvice
class Advice {
    @ExceptionHandler(Denied::class) @ResponseStatus(HttpStatus.FORBIDDEN) fun denied(e: Denied): String = "no"
    @ExceptionHandler(value = [Busy::class]) @ResponseStatus(HttpStatus.SERVICE_UNAVAILABLE) fun busy() { }
}
''',
    "src/main/kotlin/t/S.kt": '''package t
@org.springframework.stereotype.Service class S {
    fun check() { throw Denied() }
    fun load(): Unit = throw Busy()
}
''',
    "src/main/kotlin/t/C.kt": '''package t
import org.springframework.web.bind.annotation.*
import org.springframework.web.server.ResponseStatusException
import org.springframework.http.HttpStatus
import org.springframework.http.HttpStatusCode
import org.springframework.http.MediaType
import org.springframework.http.MediaType.TEXT_PLAIN_VALUE
data class Req(val email: String)
@RestController class C(private val s: S) {
    @GetMapping("/a/{id}") fun a(@PathVariable id: String): String { if (id.isEmpty()) throw NotFound("x"); return "ok" }
    @GetMapping("/b") fun b(): String { s.check(); return "ok" }
    @GetMapping("/caught") fun caught(): String { try { s.check() } catch (e: Denied) { return "later" }; return "ok" }
    @GetMapping("/local") fun local(): String { try { throw NotFound("x") } catch (e: RuntimeException) { return "x" } }
    @GetMapping("/rse") fun rse(): String { throw ResponseStatusException(HttpStatus.CONFLICT, "busy") }
    @GetMapping("/rse-code") fun rseCode(): String { throw ResponseStatusException(HttpStatusCode.valueOf(418)) }
    @GetMapping("/held") fun held(): String { val e = NotFound("x"); throw e }
    @GetMapping("/advice-void") fun adviceVoid(): String { s.load(); return "ok" }
    @PostMapping("/c", consumes = [MediaType.APPLICATION_JSON_VALUE], produces = [TEXT_PLAIN_VALUE])
    fun c(@RequestBody r: Req): String = "ok"
    @PostMapping(value = ["/d"], consumes = ["application/xml", "text/plain"]) fun d(@RequestBody r: String): String = "ok"
}
''',
}


def _view(files):
    artifacts = scan_snapshot(SourceSnapshot("local/demo", "https://example.invalid/demo", "a" * 40, None,
                                             {"build.gradle.kts": BUILD, **files}), "pair")
    inventory = artifacts["code_inventory.json"]
    apis = {}
    for api in inventory["apis"]:
        if api["path"] == "/error":
            continue
        fields = api["fields"]
        apis[(api["method"], api["path"])] = (
            sorted(json.dumps(response, sort_keys=True) for response in fields["responses"]),
            [content.get("media_type") for content in (fields["request"].get("body") or {}).get("content", [])])
    issues = sorted(issue["code"] for issue in inventory["scan"]["issues"] if "EXCEPTION" in issue["code"])
    return apis, issues


# Known difference, left as it is: Java drops the 200 of a method that only throws ResponseStatusException and never
# returns; Kotlin keeps it. Dropping it would take a response away from Kotlin results, which this change does not do.
ONLY_THROWS = {("GET", "/rse"), ("GET", "/rse-code")}
OK = json.dumps({"body": {"content": [{"media_type": None, "schema": {"type": "string"}}]}, "headers": [],
                 "status_code": "200"}, sort_keys=True)


def test_kotlin_gives_the_error_responses_and_media_types_of_java():
    java, kotlin = _view(JAVA), _view(KOTLIN)
    apis, issues = kotlin
    codes = {key: sorted(json.loads(item)["status_code"] for item in value[0]) for key, value in apis.items()}
    for key in ONLY_THROWS:
        responses, media = kotlin[0][key]
        assert OK in responses
        kotlin[0][key] = ([item for item in responses if item != OK], media)
    assert java == kotlin
    assert codes[("GET", "/a/{id}")] == ["200", "404"]
    assert codes[("GET", "/b")] == ["200", "403"]
    assert codes[("GET", "/caught")] == ["200"]                # caught around the call: not the API's response
    assert codes[("GET", "/local")] == ["200"]
    assert codes[("GET", "/rse")] == ["200", "409"]
    assert codes[("GET", "/rse-code")] == ["200", "418"]
    assert codes[("GET", "/held")] == ["200", "404"]
    assert codes[("GET", "/advice-void")] == ["200", "503"]
    assert apis[("POST", "/c")][1] == ["application/json"]
    assert [json.loads(item)["body"]["content"][0]["media_type"] for item in apis[("POST", "/c")][0]] == ["text/plain"]
    assert apis[("POST", "/d")][1] == ["application/xml", "text/plain"]
    assert issues == []


@pytest.mark.parametrize("consumes", ['[MediaType.UNKNOWN_VALUE]', '[someValue]', '["a/b", MediaType.UNKNOWN_VALUE]'])
def test_an_unknown_kotlin_media_type_gives_none_as_in_java(consumes):
    source = f'''package t
import org.springframework.web.bind.annotation.*
import org.springframework.http.MediaType
@RestController class C {{
    @PostMapping("/c", consumes = {consumes}) fun c(@RequestBody r: String): String = "ok"
}}
'''
    apis, _ = _view({"src/main/kotlin/t/C.kt": source})
    assert apis[("POST", "/c")][1] == [None]
