"""Kotlin function bodies reach the privacy taint: each supported construct carries a personal value to its sink, and
a statement the bridge does not translate makes the API partial (never a silent complete)."""
import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

HEAD = '''package t
import org.springframework.web.bind.annotation.*
import org.slf4j.LoggerFactory
import org.springframework.data.jpa.repository.JpaRepository
class Req(val email: String, val note: String, val emails: List<String>)
data class Member(var email: String? = null, var note: String? = null)
interface MemberRepository : JpaRepository<Member, Long>
class Notes(private val repository: MemberRepository) {
    private val log = LoggerFactory.getLogger(Notes::class.java)
    fun record(email: String, note: String = "") { log.info("{}", email) }
}
@RestController
class C(private val repository: MemberRepository, private val notes: Notes) {
    private val log = LoggerFactory.getLogger(C::class.java)
'''


def _scan(body, extra=''):
    files = {"pom.xml": "<project><artifactId>k</artifactId></project>",
             "src/main/kotlin/t/C.kt": HEAD + body + '\n}\n' + extra}
    artifacts = scan_snapshot(SourceSnapshot("acme/k", "https://github.com/acme/k", "a" * 40, None, files), "k")
    api = next(a for a in artifacts["code_inventory.json"]["apis"] if a["path"] == "/x")
    taint = api["code"]["privacy_taint"]
    sinks = {(f["source"]["field"], f["sink"]["kind"], f["sink"]["function"], f["sink"]["line"]) for f in taint["findings"]}
    return taint, sinks


FOUND = {
    "call_log": ('log.info("{}", r.email)', ("email", "log", "C.x")),
    "val_and_save": ('val m = Member(r.email)\n        repository.save(m)', ("email", "database", "C.x")),
    "template": ('log.info("user=${r.email} note=$r")', ("email", "log", "C.x")),
    "safe_call_elvis": ('val e = r?.email ?: "none"\n        log.info(e)', ("email", "log", "C.x")),
    "let": ('r.email.let { log.info(it) }', ("email", "log", "C.x")),
    "apply": ('val m = Member().apply { email = r.email }\n        repository.save(m)', ("email", "database", "C.x")),
    "when": ('val v = when { r.note.isEmpty() -> r.email\n            else -> "x" }\n        log.info(v)', ("email", "log", "C.x")),
    "for": ('for (n in r.emails) { log.info("{} {}", n, r.email) }', ("email", "log", "C.x")),
    "for_range": ('for (i in 0 until 2) { log.info(r.email) }', ("email", "log", "C.x")),
    "named_args": ('notes.record(note = r.note, email = r.email)', ("email", "log", "Notes.record")),
    "copy": ('val m = Member()\n        repository.save(m.copy(email = r.email))', ("email", "database", "C.x")),
}


@pytest.mark.parametrize("name", sorted(FOUND))
def test_a_supported_kotlin_construct_carries_the_value_to_its_sink(name):
    body, (field, kind, function) = FOUND[name]
    taint, sinks = _scan(f'''    @PostMapping("/x")
    fun x(@RequestBody r: Req): String {{
        {body}
        return "ok"
    }}''')
    assert any(s[:3] == (field, kind, function) for s in sinks), (taint, sinks)
    assert not any(reason.startswith("kotlin_") for reason in taint["unresolved"]), taint


def test_an_expression_body_returns_the_value_as_the_response():
    taint, sinks = _scan('''    @PostMapping("/x")
    fun x(@RequestBody r: Req): Req = r''')
    assert ("email", "response", "C.x") in {s[:3] for s in sinks}


def test_a_scanned_extension_function_is_followed_with_its_receiver():
    taint, sinks = _scan('''    @PostMapping("/x")
    fun x(@RequestBody r: Req): String {
        log.privacyNote(r.email)
        return "ok"
    }''', extra='fun org.slf4j.Logger.privacyNote(v: String) = info("v={}", v)\n')
    assert any(s[:2] == ("email", "log") for s in sinks), (taint, sinks)


def test_dropped_statements_no_longer_hide_a_flow_behind_complete():
    # before: the reassignment was dropped and the API said complete with no finding
    taint, sinks = _scan('''    @PostMapping("/x")
    fun x(@RequestBody r: Req): String {
        var m = "x"
        m = r.email
        log.info(m)
        return "ok"
    }''')
    assert ("email", "log", "C.x") in {s[:3] for s in sinks}


@pytest.mark.parametrize("statement, reason", [
    ("kotlinx.coroutines.runBlocking { log.info(r.email) }", "kotlin_coroutine_untranslated"),
    ("val (a, b) = Pair(r.email, r.note)", "kotlin_destructuring_untranslated"),
    ("val d by lazy { r.email }", "kotlin_delegated_property_untranslated"),
    ("audit(where = r.email)", "kotlin_named_arguments_uncertain"),
])
def test_an_untranslated_kotlin_statement_makes_the_api_partial(statement, reason):
    taint, _ = _scan(f'''    @PostMapping("/x")
    fun x(@RequestBody r: Req): String {{
        {statement}
        return "ok"
    }}''')
    assert taint["status"] == "partial"
    assert reason in taint["unresolved"], taint
