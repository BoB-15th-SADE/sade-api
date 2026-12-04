"""A Kotlin call or property read written without a receiver goes to the implicit `this`: the receiver of an extension
function, the value with(x) / x.run / x.apply hands its lambda, or the object a method runs on. The value it holds is
followed there, and what is not followed makes the API partial, never a silent complete."""
import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

HEAD = '''package t
import org.springframework.web.bind.annotation.*
import org.slf4j.LoggerFactory
import org.springframework.data.jpa.repository.JpaRepository
private val log = LoggerFactory.getLogger("t")
data class Req(val email: String, val note: String)
data class Member(val email: String)
interface MemberRepository : JpaRepository<Member, Long>
fun String.normalized(): String = trim().lowercase()
fun String.normalizedThis(): String = this.trim()
fun String.unknownCall(): String = mystery()
fun Req.toMember(): Member = Member(email = email)
class Box(val email: String) { fun shout() = log.info("e={}", email); fun relay() = shout() }
@RestController
class C(private val repository: MemberRepository) {
    fun helper(value: String) { log.info("h={}", value) }
    @PostMapping("/x") fun x(@RequestBody r: Req): String {
        '''


def _scan(body):
    files = {"pom.xml": "<project><artifactId>demo</artifactId></project>",
             "src/main/kotlin/t/C.kt": HEAD + body + '\n        return "ok"\n    }\n}\n'}
    artifacts = scan_snapshot(SourceSnapshot("local/demo", "https://example.invalid/demo", "a" * 40, None, files),
                              "demo")
    api = next(a for a in artifacts["code_inventory.json"]["apis"] if a["path"] == "/x")
    taint = api["code"]["privacy_taint"]
    return taint, {(f["source"]["field"], f["sink"]["kind"]) for f in taint["findings"]}, artifacts


@pytest.mark.parametrize("body, sink", [
    ('log.info("e={}", r.email.normalized())', "log"),           # trim() in fun String.normalized()
    ('log.info("e={}", r.email.normalizedThis())', "log"),       # this.trim(): `this` is the String
    ('r.email.run { log.info("e={}", trim()) }', "log"),         # trim() on the value run hands its lambda
    ('with(r) { repository.save(toMember()) }', "database"),     # toMember() on the value with hands its lambda
    ('r.apply { repository.save(toMember()) }', "database"),
    ('r.run { helper(email) }', "log"),                          # helper is the controller's: the outer `this`
    ('Box(r.email).relay()', "log"),                             # email handed to Box's constructor, read in its method
])
def test_a_call_on_the_implicit_receiver_carries_the_value_and_stays_complete(body, sink):
    taint, sinks, _ = _scan(body)
    assert ("email", sink) in sinks, taint
    assert taint["status"] == "complete", taint


@pytest.mark.parametrize("body", [
    'log.info("e={}", r.email.unknownCall())',                   # mystery() on the String: not a call the scan reads
])
def test_an_implicit_receiver_value_the_scan_does_not_follow_is_partial(body):
    taint, sinks, _ = _scan(body)
    assert taint["status"] == "partial", taint
    assert not sinks


def test_a_value_used_inside_a_scope_lambda_by_an_outer_member_stays_complete():
    taint, sinks, _ = _scan('r.email.run { log.info(this) }\n        r.run { log.info("n={}", note) }')
    assert ("email", "log") in sinks
    assert taint["status"] == "complete", taint


def test_the_call_graph_follows_a_call_on_the_value_with_hands_its_lambda():
    _, _, artifacts = _scan('with(r) { repository.save(toMember()) }')
    graph = artifacts["code_flow.json"]["call_graph"]
    names = {item["id"]: item["function"] for item in graph["functions"]}
    assert ("C.x", "CKt.toMember") in {(names[edge["from"]], names[edge["to"]]) for edge in graph["edges"]}


def test_a_call_inside_with_on_a_library_value_goes_to_the_class_that_has_it_and_is_partial():
    # with(session) { helper(..) }: the scan cannot list WebSession's members, the controller has helper(): the call
    # is kept in the call graph, and the guess makes the API partial
    body = ('val session: org.springframework.web.server.WebSession = TODO()\n'
            '        with(session) { helper(r.email) }')
    taint, sinks, artifacts = _scan(body)
    graph = artifacts["code_flow.json"]["call_graph"]
    names = {item["id"]: item["function"] for item in graph["functions"]}
    assert ("C.x", "C.helper") in {(names[edge["from"]], names[edge["to"]]) for edge in graph["edges"]}
    assert ("email", "log") in sinks
    assert taint["status"] == "partial" and "call_target_unresolved" in taint["unresolved"], taint


def test_a_member_of_a_library_value_inside_with_stays_on_that_value():
    # attributes is WebSession's own, not the controller's: no edge to the controller, no guess
    body = ('val session: org.springframework.web.server.WebSession = TODO()\n'
            '        with(session) { log.info("a={}", attributes.size) }')
    _, _, artifacts = _scan(body)
    graph = artifacts["code_flow.json"]["call_graph"]
    names = {item["id"]: item["function"] for item in graph["functions"]}
    assert not [edge for edge in graph["edges"] if names[edge["from"]] == "C.x"]
