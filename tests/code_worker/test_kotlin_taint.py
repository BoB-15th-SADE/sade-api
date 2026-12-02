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
class C(private val repository: MemberRepository, private val notes: Notes, private val scope: kotlinx.coroutines.CoroutineScope) {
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
    "run_blocking": ('kotlinx.coroutines.runBlocking { log.info(r.email) }', ("email", "log", "C.x")),
    "launch": ('scope.launch { log.info(r.email) }', ("email", "log", "C.x")),
    "async_await": ('val d = scope.async { r.email }\n        log.info(d.await())', ("email", "log", "C.x")),
    "with_context": ('val e = withContext(Dispatchers.IO) { r.email }\n        log.info(e)', ("email", "log", "C.x")),
    "flow": ('flow { emit(r.email) }.map { "to:" + it }.collect { log.info(it) }', ("email", "log", "C.x")),
    "destructure_pair": ('val (a, b) = Pair(r.note, r.email)\n        log.info(b)', ("email", "log", "C.x")),
    "destructure_data": ('val (e, n) = Member(r.email, r.note)\n        log.info(e)', ("email", "log", "C.x")),
    "lazy": ('val d by lazy { r.email }\n        log.info(d)', ("email", "log", "C.x")),
    "return_at_let": ('val v = r.email.let { if (it.isEmpty()) return@let "none"\n            it }\n        log.info(v)', ("email", "log", "C.x")),
    "return_at_foreach": ('r.emails.forEach { if (it.isEmpty()) return@forEach\n            log.info(r.email) }', ("email", "log", "C.x")),
    "compound": ('var s = "to:"\n        s += r.email\n        log.info(s)', ("email", "log", "C.x")),
    "object_expression": ('val cb = object : Runnable { override fun run() { log.info(r.email) } }\n        cb.run()', ("email", "log", "C.x")),
    "list_of": ('for (e in listOf(r.note, r.email)) { log.info(e) }', ("email", "log", "C.x")),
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


def test_a_suspend_handler_and_service_are_followed_and_complete():
    taint, sinks = _scan('''    @PostMapping("/x")
    suspend fun x(@RequestBody r: Req): String {
        notes.record(r.email)
        return "ok"
    }''')
    assert ("email", "log", "Notes.record") in {s[:3] for s in sinks}
    assert taint["status"] == "complete", taint


def test_a_data_class_constructor_carries_each_value_into_its_member():
    taint, sinks = _scan('''    @PostMapping("/x")
    fun x(@RequestBody r: Req): String {
        repository.save(Member(email = r.email))
        return "ok"
    }''')
    assert ("email", "database", "C.x") in {s[:3] for s in sinks}
    assert "constructor_unresolved" not in taint["unresolved"], taint


@pytest.mark.parametrize("statement, reason", [
    ("val d by kotlin.properties.Delegates.notNull<String>()", "kotlin_delegated_property_untranslated"),
    ("val (a, b) = repository.findAll()", "kotlin_destructuring_untranslated"),
    ("log.info(buildString { append(r.email) })", "kotlin_builder_untranslated"),
    ("outer@ for (e in r.emails) { for (f in r.emails) { break@outer } }", "kotlin_label_untranslated"),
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
