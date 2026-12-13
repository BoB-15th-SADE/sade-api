"""Kotlin function bodies reach the privacy taint: each supported construct carries a personal value to its sink, and
a statement the bridge does not translate makes the API partial (never a silent complete)."""
import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

HEAD = '''package t
import org.springframework.web.bind.annotation.*
import org.slf4j.LoggerFactory
import org.springframework.data.jpa.repository.JpaRepository
class Req(val email: String, val note: String, val emails: List<String>, val userEmails: List<String> = emptyList())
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


# read from the Kotlin syntax tree: each construct gives its sink a finding and leaves the API complete
NATIVE = {
    "template_member": ('log.info("user=${r.email}")', ("email", "log", "C.x")),
    "multiline_template": ('log.info("""user ${r.email}""")', ("email", "log", "C.x")),
    "cast": ('log.info(r.email as String)', ("email", "log", "C.x")),
    "safe_cast": ('log.info(r.email as? String)', ("email", "log", "C.x")),
    "not_null": ('log.info(r.email!!)', ("email", "log", "C.x")),
    "parenthesized": ('log.info((r.email))', ("email", "log", "C.x")),
    "annotated": ('log.info(@Suppress("x") r.email)', ("email", "log", "C.x")),
    "map_of_index": ('val m = mapOf("e" to r.email)\n        log.info(m["e"])', ("email", "log", "C.x")),
    "map_of_get": ('val m = mapOf("e" to r.email)\n        log.info(m.getValue("e"))', ("email", "log", "C.x")),
    "map_set_index": ('val m = mutableMapOf<String, String>()\n        m["e"] = r.email\n        log.info(m["e"])',
                      ("email", "log", "C.x")),
    "infix_pair": ('val p = "e" to r.email\n        log.info(p.second)', ("email", "log", "C.x")),
    "pair": ('val p = Pair(r.note, r.email)\n        log.info(p.second)', ("email", "log", "C.x")),
    "destructure_infix_pair": ('val (a, b) = r.note to r.email\n        log.info(b)', ("email", "log", "C.x")),
    "list_index": ('log.info(r.userEmails[0])', ("userEmails", "log", "C.x")),
    "list_of_index": ('val l = listOf(r.email)\n        log.info(l[0])', ("email", "log", "C.x")),
    "function_reference": ('r.userEmails.forEach(log::info)', ("userEmails", "log", "C.x")),
    "take_if": ('val e = r.email.takeIf { it.isNotBlank() }\n        log.info(e)', ("email", "log", "C.x")),
    "take_unless": ('val e = r.email.takeUnless { it.isBlank() }\n        log.info(e)', ("email", "log", "C.x")),
    "run_receiver": ('r.email.run { log.info(this) }', ("email", "log", "C.x")),
    "when_subject": ('when (val e = r.email) {\n            "" -> log.info("none")\n            else -> log.info(e)\n        }',
                     ("email", "log", "C.x")),
    "catch_block": ('try { audit() } catch (e: Exception) { log.info(r.email) }', ("email", "log", "C.x")),
    "while": ('while (r.note.isEmpty()) { log.info(r.email); break }', ("email", "log", "C.x")),
    "for_without_braces": ('for (e in r.userEmails) log.info(e)', ("userEmails", "log", "C.x")),
    "for_destructured_map": ('for ((k, v) in mapOf("e" to r.email)) log.info(v)', ("email", "log", "C.x")),
    "member_assignment": ('val m = Member()\n        m.email = r.email\n        repository.save(m)', ("email", "database", "C.x")),
}


@pytest.mark.parametrize("name", sorted(NATIVE))
def test_a_kotlin_expression_carries_the_value_and_stays_complete(name):
    body, expected = NATIVE[name]
    taint, sinks = _scan(f'''    @PostMapping("/x")
    fun x(@RequestBody r: Req): String {{
        {body}
        return "ok"
    }}''')
    assert expected in {s[:3] for s in sinks}, (taint, sinks)
    assert taint["status"] == "complete", taint


@pytest.mark.parametrize("members, extra", [
    ('', 'private val logger = mu.KotlinLogging.logger {}\n'),
    ('    companion object { private val logger = io.github.oshai.kotlinlogging.KotlinLogging.logger {} }\n', ''),
])
def test_a_kotlin_logging_logger_is_a_log_sink_with_a_lambda_message(members, extra):
    taint, sinks = _scan(members + '''    @PostMapping("/x")
    fun x(@RequestBody r: Req): String {
        logger.info { "user ${r.email}" }
        return "ok"
    }''', extra)
    assert ("email", "log", "C.x") in {s[:3] for s in sinks}, (taint, sinks)
    assert taint["status"] == "complete", taint


def test_an_expression_body_with_block_branches_is_walked():
    taint, sinks = _scan('''    @PostMapping("/x")
    fun x(@RequestBody r: Req) = if (r.note.isEmpty()) {
        "a"
    } else {
        repository.save(Member(r.email))
        "b"
    }''')
    assert ("email", "database", "C.x") in {s[:3] for s in sinks}, (taint, sinks)
    assert taint["status"] == "complete", taint


def test_a_block_body_returns_only_what_its_return_gives():
    taint, sinks = _scan('''    @PostMapping("/x")
    fun x(@RequestBody r: Req) {
        r.email.let { log.info("seen") }
    }''')
    assert "response" not in {s[1] for s in sinks}, (taint, sinks)


@pytest.mark.parametrize("body", [
    'log.info(r.email.length)',
    'log.info(r.userEmails.size)',
    'if (r.email == "x") log.info("y")',
    'log.info(r.email.isNotBlank())',
])
def test_a_check_or_size_of_the_value_is_not_the_value(body):
    taint, sinks = _scan(f'''    @PostMapping("/x")
    fun x(@RequestBody r: Req): String {{
        {body}
        return "ok"
    }}''')
    assert not sinks, (taint, sinks)
    assert taint["status"] == "complete", taint


# pairs of the cases above: the same value handed to what the trace does not read is partial, never complete
@pytest.mark.parametrize("body, reason", [
    ('log.info(Library.wrap(r.email))', "call_target_unresolved"),
    ('r.userEmails.forEach(::unknownFn)', "call_target_unresolved"),
    ('log.info(r.email concat "x")', "expression_unresolved"),
    ('log.info(r.email.foo)', "expression_unresolved"),
    ('val f = r::email\n        log.info(f.get())', "expression_unresolved"),
    ('for ((a, b) in listOf(r)) log.info(b)', "kotlin_destructuring_untranslated"),
    ('val o = Member()\n        o.email = r.email\n        notes.keep(o)', "call_target_unresolved"),
])
def test_an_unread_kotlin_expression_keeps_the_api_partial(body, reason):
    taint, _ = _scan(f'''    @PostMapping("/x")
    fun x(@RequestBody r: Req): String {{
        {body}
        return "ok"
    }}''')
    assert taint["status"] == "partial", taint
    assert reason in taint["unresolved"], taint


def test_a_property_typed_by_its_literal_initializer_is_a_request_field():
    taint, sinks = _scan('''    @PostMapping("/x")
    fun x(@ModelAttribute p: Profile): String {
        repository.save(Member(p.email))
        return "ok"
    }''', extra='class Profile {\n    var email = ""\n    var visits = 0\n}\n')
    assert ("email", "database", "C.x") in {s[:3] for s in sinks}, (taint, sinks)
    assert "request_fields_partial" not in taint["unresolved"], taint


@pytest.mark.parametrize("read", ['params["email"]', 'params.get("email")'])
def test_a_request_map_read_by_a_literal_key_is_a_source(read):
    taint, sinks = _scan(f'''    @PostMapping("/x")
    fun x(@RequestParam params: Map<String, String>): String {{
        log.info({read})
        return "ok"
    }}''')
    assert ("email", "log", "C.x") in {s[:3] for s in sinks}, (taint, sinks)
    assert taint["status"] == "complete", taint


def test_a_request_map_handed_to_a_method_of_the_scan_is_read_there():
    taint, sinks = _scan('''    @PostMapping("/x")
    fun x(@RequestParam params: Map<String, String>): String {
        show(params)
        return "ok"
    }
    fun show(p: Map<String, String>) { log.info(p["email"]) }''')
    assert ("email", "log", "C.show") in {s[:3] for s in sinks}, (taint, sinks)
    assert taint["status"] == "complete", taint


@pytest.mark.parametrize("body", [
    'val all = params.toMutableMap()\n        log.info(all["email"])',
    'notes.read(params)',
])
def test_a_request_map_handed_to_what_the_trace_does_not_read_is_partial(body):
    taint, _ = _scan(f'''    @PostMapping("/x")
    fun x(@RequestParam params: Map<String, String>): String {{
        {body}
        return "ok"
    }}''')
    assert taint["status"] == "partial", taint
    assert "request_map_unresolved" in taint["unresolved"], taint


def test_a_request_map_read_under_a_built_key_is_partial():
    taint, _ = _scan('''    @PostMapping("/x")
    fun x(@RequestParam params: Map<String, String>): String {
        val prefix = "user"
        log.info(params.get("${prefix}Email"))
        return "ok"
    }''')
    assert taint["status"] == "partial", taint
    assert "request_map_unresolved" in taint["unresolved"], taint


# @InitBinder field lists, as the Java trace reads them: form binding only, an unread list kept with a reason
_FORM = 'class Form {\n    var email = ""\n    var phone = ""\n}\n'


def _bound(binder, parameter="f: Form", extra=""):
    taint, sinks = _scan(f'''    {binder}
    @PostMapping("/x")
    fun x({parameter}): String {{
        log.info(f.email)
        log.info(f.phone)
        return "ok"
    }}''', _FORM + extra)
    return {s[0] for s in sinks if s[2] == "C.x"}, taint


_BIND = '@InitBinder{names} fun bind(binder: org.springframework.web.bind.WebDataBinder) {{ {body} }}'


@pytest.mark.parametrize("names, body, parameter, fields", [
    ("", 'binder.setAllowedFields("email", "id")', "f: Form", {"email"}),
    ("", 'binder.setDisallowedFields("phone")', "f: Form", {"email"}),
    ('("other")', 'binder.setAllowedFields("email")', "f: Form", {"email", "phone"}),
    ('("form")', 'binder.setAllowedFields("email")', "f: Form", {"email"}),
    ("", 'binder.setAllowedFields("email")', "@RequestBody f: Form", {"email", "phone"}),
])
def test_a_binder_field_list_decides_the_form_sources(names, body, parameter, fields):
    found, taint = _bound(_BIND.format(names=names, body=body), parameter)
    assert found == fields, taint
    assert "init_binder_unresolved" not in taint["unresolved"], taint


def test_an_advice_binder_applies_to_the_controllers_it_takes():
    advice = ('@org.springframework.web.bind.annotation.ControllerAdvice{scope}\nclass Binders {{\n'
              '    @InitBinder fun bind(b: org.springframework.web.bind.WebDataBinder) {{ b.setAllowedFields("email") }}\n}}\n')
    assert _bound("", extra=advice.format(scope=""))[0] == {"email"}
    found, taint = _bound("", extra=advice.format(scope='(basePackages = ["other"])'))
    assert found == {"email", "phone"}
    assert "init_binder_unresolved" not in taint["unresolved"], taint


@pytest.mark.parametrize("body", ['binder.setAllowedFields(*fields)', 'binder.apply { setAllowedFields("email") }',
                                  'if (binder.target is String) binder.setAllowedFields("email")',
                                  'if (binder.objectName == "a") binder.setDisallowedFields("phone") '
                                  'else binder.setDisallowedFields("id")',
                                  'if (binder.target == null) return\n binder.setDisallowedFields("phone")',
                                  'listOf("phone").forEach { binder.setDisallowedFields(it) }'])
def test_a_binder_list_that_is_not_read_keeps_every_field_with_a_reason(body):
    found, taint = _bound(_BIND.format(names="", body=body))
    assert found == {"email", "phone"}, taint
    assert "init_binder_unresolved" in taint["unresolved"], taint


@pytest.mark.parametrize("body, fields", [
    ('binder.setDisallowedFields("phone")\n binder.setDisallowedFields("id")', {"email", "phone"}),   # the last call wins
    ('binder.setAllowedFields("phone")\n binder.setAllowedFields("email")', {"email"}),
    ('binder.setDisallowedFields("id") // binder.setDisallowedFields("phone")\n', {"email", "phone"}),   # a comment
    ('/* binder.setAllowedFields("email") */ binder.setDisallowedFields("id")', {"email", "phone"}),
    ('binder.setAllowedFields("e*")', {"email"}),                                     # Spring's simple pattern
    ('binder.setAllowedFields("*one")', {"phone"}),
    ('binder.setDisallowedFields("PHONE")', {"email"}),                               # disallowed: case ignored
    ('binder.setAllowedFields("Email")', set()),                                      # allowed: case kept
    ('binder.disallowedFields = arrayOf("phone")', {"email"}),
])
def test_a_binder_list_is_read_as_spring_applies_it(body, fields):
    found, taint = _bound(_BIND.format(names="", body=body))
    assert found == fields, taint
    assert "init_binder_unresolved" not in taint["unresolved"], taint


_NESTED = 'class Addr { var email = "" }\nclass NForm {\n    var phone = ""\n    var address: Addr = Addr()\n' \
          '    var userEmails: List<String> = listOf()\n}\n'


@pytest.mark.parametrize("body, fields", [
    ('binder.setAllowedFields("address")', set()),                     # a whole parameter name: not address.email
    ('binder.setAllowedFields("address.*")', {"address.email"}),
    ('binder.setAllowedFields("address.email")', {"address.email"}),
    ('binder.setDisallowedFields("address")', {"address.email", "phone", "userEmails"}),
    ('binder.setDisallowedFields("userEmails")', {"address.email", "phone", "userEmails"}),   # userEmails[0] binds
    ('binder.setDisallowedFields("userEmails*")', {"address.email", "phone"}),
    ('binder.setAllowedFields("userEmails[0]")', {"userEmails"}),
    ('binder.setDisallowedFields("phone[0]")', {"address.email", "phone", "userEmails"}),
])
def test_a_binder_pattern_matches_nested_and_indexed_parameter_names_as_spring_does(body, fields):
    taint, sinks = _scan(f'''    @InitBinder fun bind(binder: org.springframework.web.bind.WebDataBinder) {{ {body} }}
    @PostMapping("/x")
    fun x(f: NForm): String {{
        log.info(f.address.email)
        log.info(f.phone)
        log.info(f.userEmails[0])
        return "ok"
    }}''', _NESTED)
    assert {s[0] for s in sinks} == fields, taint
    assert "init_binder_unresolved" not in taint["unresolved"], taint


def _handler(body, params="@RequestBody r: Req", extra=""):
    return _scan(f'''    @PostMapping("/x")
    fun x({params}): String {{
        {body}
        return "ok"
    }}''', extra)


# a value the trace follows to its sink, with the API complete: each case was dropped (or misplaced) before
FOLLOWED = {
    # return@label gives the lambda's value
    "return_at_let_value": ('val v = r.email.let { if (it.contains("@")) return@let it\n            "none" }\n'
                            '        log.info(v)', ("email", "log", "C.x")),
    "return_at_explicit_label": ('val v = r.email.let lbl@{ if (it.isEmpty()) return@lbl "x"\n            it }\n'
                                 '        log.info(v)', ("email", "log", "C.x")),
    # what a lambda assigns outside it
    "let_assigns": ('var h = ""\n        r.email.let { h = it }\n        log.info(h)', ("email", "log", "C.x")),
    "for_each_accumulates": ('var all = ""\n        r.userEmails.forEach { all += it }\n        log.info(all)',
                             ("userEmails", "log", "C.x")),
    "apply_two_members": ('val m = Member().apply {\n            email = r.email\n            note = "n"\n        }\n'
                          '        repository.save(m)', ("email", "database", "C.x")),
    "also_two_members": ('val m = Member().also { it.email = r.email; it.note = "n" }\n        repository.save(m)',
                         ("email", "database", "C.x")),
    "with_local": ('val m = Member()\n        with(m) { email = r.email; note = "n" }\n        repository.save(m)',
                   ("email", "database", "C.x")),
    "run_local": ('val m = Member()\n        m.run { email = r.email; note = "x" }\n        repository.save(m)',
                  ("email", "database", "C.x")),
    "apply_sees_outer_it": ('r.userEmails.forEach { repository.save(Member().apply { email = it }) }',
                            ("userEmails", "database", "C.x")),
    "elvis_run": ('var s = ""\n        val v = r.note.takeIf { it.isNotEmpty() } ?: run { s = r.email; "" }\n'
                  '        log.info(s)', ("email", "log", "C.x")),
    # a request view or a map body held in a local
    "view_in_local": ('val m = params\n        log.info(m["email"])', ("email", "log", "C.x")),
    # try / catch, loops
    "catch_sees_try": ('var e = ""\n        try { e = r.email; audit() } catch (ex: Exception) { log.info(e) }',
                       ("email", "log", "C.x")),
    "for_carries": ('var prev = ""\n        for (e in r.userEmails) { log.info(prev); prev = e }',
                    ("userEmails", "log", "C.x")),
    "while_carries": ('var prev = ""\n        var i = 0\n        while (i < 2) { log.info(prev); prev = r.email; i++ }',
                      ("email", "log", "C.x")),
    "do_while_carries": ('var prev = ""\n        var i = 0\n        do { log.info(prev); prev = r.email; i++ } '
                         'while (i < 2)', ("email", "log", "C.x")),
    "for_each_carries": ('var prev = ""\n        r.userEmails.forEach { log.info(prev); prev = it }',
                         ("userEmails", "log", "C.x")),
    # local functions and lambdas called
    "local_lambda": ('val f = { r.email }\n        log.info(f())', ("email", "log", "C.x")),
    "local_lambda_parameter": ('val f = { e: String -> e }\n        log.info(f.invoke(r.email))', ("email", "log", "C.x")),
    "local_function_closure": ('fun helper() = r.email\n        log.info(helper())', ("email", "log", "C.x")),
    "local_function_parameter": ('fun helper(e: String) { log.info(e) }\n        helper(r.email)',
                                 ("email", "log", "C.x")),
    "anonymous_function_call": ('val f = fun(e: String): String { return e }\n        log.info(f(r.email))',
                                ("email", "log", "C.x")),
    # lambda parameters: two, destructured, indexed
    "map_for_each_destructured": ('val m = mapOf("e" to r.email)\n        m.forEach { (k, v) -> log.info(v) }',
                                  ("email", "log", "C.x")),
    "map_for_each_two": ('val m = mapOf("e" to r.email)\n        m.forEach { k, v -> log.info(v) }',
                         ("email", "log", "C.x")),
    "pairs_destructured": ('listOf(r.note to r.email).forEach { (a, b) -> log.info(b) }', ("email", "log", "C.x")),
    "for_each_indexed": ('r.userEmails.forEachIndexed { i, e -> log.info(e) }', ("userEmails", "log", "C.x")),
    # object expressions: properties, init blocks, methods called
    "object_property": ('val o = object { val e = r.email }\n        log.info(o.e)', ("email", "log", "C.x")),
    "object_init": ('val o = object { init { log.info(r.email) } }', ("email", "log", "C.x")),
    "object_method": ('val o = object { fun get(): String { return r.email } }\n        log.info(o.get())',
                      ("email", "log", "C.x")),
}


@pytest.mark.parametrize("name", sorted(FOLLOWED))
def test_a_value_through_a_kotlin_scope_is_followed_and_complete(name):
    body, expected = FOLLOWED[name]
    params = "@RequestParam params: Map<String, String>" if name == "view_in_local" else "@RequestBody r: Req"
    taint, sinks = _handler(body, params)
    assert expected in {s[:3] for s in sinks}, (taint, sinks)
    assert taint["status"] == "complete", taint


@pytest.mark.parametrize("extra", [
    'class P(val email: String) {\n    val label: String get() = email\n}\n',
    'class P(val email: String) {\n    val label: String\n        get() { return "to:" + email }\n}\n',
    'class P(val email: String) {\n    val label: String = email.uppercase()\n}\n',
    'class P(val email: String)\nval P.label: String get() = email\n',
])
def test_a_property_computed_from_a_request_field_carries_it(extra):
    taint, sinks = _handler('log.info(p.label)', "@RequestBody p: P", extra)
    assert ("email", "log", "C.x") in {s[:3] for s in sinks}, (taint, sinks)
    assert taint["status"] == "complete", taint


def test_a_class_init_block_runs_with_the_constructor_arguments():
    taint, sinks = _handler('Audit(r.email)', extra='class Audit(val v: String) {\n'
                            '    private val log = org.slf4j.LoggerFactory.getLogger(Audit::class.java)\n'
                            '    init { log.info(v) }\n}\n')
    assert ("email", "log", "Audit.<init>") in {s[:3] for s in sinks}, (taint, sinks)
    assert taint["status"] == "complete", taint


@pytest.mark.parametrize("member", [
    'fun pick(e: String): String = e.let { if (it.contains("@")) return it\n        "none" }',
    'fun pick(e: String): String = e.run { if (isNotEmpty()) return this\n        "none" }',
])
def test_a_return_in_a_lambda_leaves_its_own_function_not_the_caller(member):
    # before: the callee's return went to the handler: a false response flow, and its value lost
    taint, sinks = _scan(f'''    @PostMapping("/x")
    fun x(@RequestBody r: Req): String {{
        log.info(pick(r.email))
        return "ok"
    }}
    {member}''')
    assert {s[:3] for s in sinks} == {("email", "log", "C.x")}, (taint, sinks)
    assert taint["status"] == "complete", taint


def test_a_return_in_a_lambda_of_an_expression_body_handler_is_its_response():
    taint, sinks = _scan('''    @PostMapping("/x")
    fun x(@RequestBody r: Req): String = r.note.let { if (it.isEmpty()) return r.email
        "x" }''')
    assert ("email", "response", "C.x") in {s[:3] for s in sinks}, (taint, sinks)
    assert taint["status"] == "complete", taint


@pytest.mark.parametrize("body", [
    'fun helper(): String { return r.email }',
    'val f = fun(): String { return r.email }',
    'val cb = object : java.util.concurrent.Callable<String> { override fun call(): String { return r.email } }',
    'val v = r.note.let { if (it.isEmpty()) return@let r.email\n            "x" }',
])
def test_a_return_of_a_nested_function_or_lambda_is_not_the_handler_response(body):
    taint, sinks = _handler(body)
    assert not sinks, (taint, sinks)
    assert taint["status"] == "complete", taint


@pytest.mark.parametrize("member, body", [
    ('    var last = ""\n', 'last = r.email\n        log.info(last)'),
    ('    var last = ""\n', 'this.last = r.email\n        log.info(last)'),
])
def test_a_write_to_a_class_property_is_kept_and_partial(member, body):
    taint, sinks = _scan(member + f'''    @PostMapping("/x")
    fun x(@RequestBody r: Req): String {{
        {body}
        return "ok"
    }}''')
    assert ("email", "log", "C.x") in {s[:3] for s in sinks}, (taint, sinks)
    assert taint["status"] == "partial", taint
    assert "object_mutation_unresolved" in taint["unresolved"], taint


@pytest.mark.parametrize("body, reason", [
    ('val ms = listOf(Member())\n        ms.forEach { it.email = r.email }\n        repository.saveAll(ms)',
     "object_mutation_unresolved"),
    ('listOf(r).forEach { (a, b) -> log.info(b) }', "kotlin_destructuring_untranslated"),
    ('val v = r.email.let { if (it.isEmpty()) return@nowhere it\n            it }', "expression_unresolved"),
])
def test_a_lambda_effect_the_trace_does_not_follow_is_partial(body, reason):
    taint, _ = _handler(body)
    assert taint["status"] == "partial", taint
    assert reason in taint["unresolved"], taint


@pytest.mark.parametrize("body", [
    'val log = Audit()\n        log.info(r.email)',
    'val log = mutableListOf<String>()\n        log.add("x")',
])
def test_a_local_named_log_is_a_logger_only_by_its_type(body):
    taint, sinks = _handler(body, extra='class Audit { fun info(v: String) {} }\n')
    assert not any(s[1] == "log" for s in sinks), (taint, sinks)
    assert taint["status"] == "complete", taint


@pytest.mark.parametrize("params, body, field", [
    ('req: org.springframework.web.reactive.function.server.ServerRequest',
     'val qp = req.queryParams()\n        log.info(qp.getFirst("email"))', "email"),
    ('req: org.springframework.web.reactive.function.server.ServerRequest',
     'val h = req.headers()\n        log.info(h.firstHeader("x-user-email"))', "x-user-email"),
    ('request: jakarta.servlet.http.HttpServletRequest',
     'val pm = request.parameterMap\n        log.info(pm["email"])', "email"),
    ('request: jakarta.servlet.http.HttpServletRequest', 'log.info(request.parameterMap["email"])', "email"),
    ('@RequestBody body: Map<String, Any>', 'val b = body as Map<String, String>\n        log.info(b["email"])', "email"),
    ('@RequestBody body: Map<String, Any>',
     'val u = body["user"] as Map<String, String>\n        log.info(u["email"])', "email"),
    ('@RequestHeader headers: org.springframework.http.HttpHeaders',
     'log.info(headers.getFirst("X-User-Email"))', "X-User-Email"),
])
def test_a_request_view_held_in_a_local_is_read_by_key(params, body, field):
    taint, sinks = _handler(body, params)
    assert (field, "log", "C.x") in {s[:3] for s in sinks}, (taint, sinks)
    assert taint["status"] == "complete", taint


def test_a_request_view_used_whole_is_partial():
    taint, _ = _handler('val q = req.queryParams()\n        log.info(q)',
                        'req: org.springframework.web.reactive.function.server.ServerRequest')
    assert taint["status"] == "partial", taint
    assert "request_map_unresolved" in taint["unresolved"], taint


def test_a_member_of_a_class_the_grammar_did_not_read_whole_is_partial():
    # the one-line getter is a tree-sitter-kotlin parse error: label is not known, so it is not dropped as complete
    taint, _ = _handler('log.info(p.label)', "@RequestBody p: P",
                        'class P(val email: String) { val label: String get() = email }\n')
    assert taint["status"] == "partial", taint
    assert "expression_unresolved" in taint["unresolved"], taint


def test_a_copy_argument_with_an_elvis_default_is_the_new_member():
    # copy(email = r.email?.trim() ?: m.email): the copy holds the request value under email, read back by n.email
    taint, sinks = _scan('''    @PostMapping("/x")
    fun x(@RequestBody r: Req): String {
        val m = MemberStore().load() ?: throw IllegalStateException("none")
        val n = m.copy(email = r.email?.trim() ?: m.email)
        log.info("updated ${n.email}")
        repository.save(n)
        return "ok"
    }''', 'class MemberStore { fun load(): Member? = null }\n')
    assert {("email", "log", "C.x"), ("email", "database", "C.x")} <= {s[:3] for s in sinks}, (taint, sinks)
    assert taint["status"] == "complete", taint


def test_a_member_a_copy_replaces_no_longer_holds_the_old_value():
    taint, sinks = _scan('''    @PostMapping("/x")
    fun x(@RequestBody r: Req): String {
        val m = Member()
        m.email = r.email
        val n = m.copy(email = "none")
        log.info("updated ${n.email}")
        return "ok"
    }''')
    assert not sinks and taint["status"] == "complete", (taint, sinks)
