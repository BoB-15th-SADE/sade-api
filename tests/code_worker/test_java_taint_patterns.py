"""Common Spring patterns the Java privacy trace reads: each rule finds the flow (or drops the reason), and an
unknown case of the same shape keeps its reason."""
import pytest

from tests.code_worker.test_taint_accuracy import POM, _flows, _scan, _taint

_HEAD = """
package demo;
import java.util.*;
import org.springframework.web.bind.annotation.*;
"""
_LOG = 'private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(C.class);'


def _app(handler: str, *types: str, imports: str = "", path: str = "/x"):
    """One controller (handler body given whole) plus extra top-level types, scanned; (flows, taint of `path`)."""
    files = {"pom.xml": POM, "src/main/java/demo/C.java": _HEAD + imports + "\n".join(types) + f"""
        @RestController class C {{
            {_LOG}
            {handler}
        }}"""}
    artifacts = _scan(files)
    return _flows(artifacts), _taint(artifacts, path)


def _reasons(taint):
    return set(taint.get("unresolved", []))


# ----- request fields: collections, maps, enums, dates -----
def test_request_list_and_map_fields_are_followed_to_their_elements():
    flows, taint = _app(
        '@PostMapping("/x") void x(@RequestBody Order o) { for (Line l : o.lines) log.info(l.email); }',
        "enum Kind { A, B }",
        "class Line { String email; Kind kind; java.time.ZonedDateTime at; }",
        "class Order { List<Line> lines; Map<Kind, Line> byKind; Date created; }")
    assert ("lines.email", ("email",), "log", "C.x") in flows
    assert "request_fields_partial" not in _reasons(taint)


def test_a_field_of_a_generic_the_model_does_not_read_keeps_request_fields_partial():
    _, taint = _app('@PostMapping("/x") void x(@RequestBody Order o) { log.info("ok"); }',
                    "class Line { String email; }", "class Order { Map<Line, Line> lines; }")
    assert "request_fields_partial" in _reasons(taint)


def test_a_request_body_list_is_read_like_its_elements():
    flows, _ = _app('@PostMapping("/x") void x(@RequestBody List<@jakarta.validation.Valid Line> lines) '
                    '{ lines.forEach(l -> log.info(l.email)); }', "class Line { String email; }")
    assert ("email", ("email",), "log", "C.x") in flows


def test_a_request_body_list_of_an_unread_type_keeps_request_type_unresolved():
    _, taint = _app('@PostMapping("/x") void x(@RequestBody List<lib.Line> lines) { log.info("ok"); }')
    assert "request_type_unresolved" in _reasons(taint)


# ----- library calls -----
def test_a_spring_password_encoder_gives_a_one_way_hash():
    flows, taint = _app('@PostMapping("/x") void x(@RequestParam String password) { log.info(encoder.encode(password)); }'
                        'private PasswordEncoder encoder;',
                        imports="import org.springframework.security.crypto.password.PasswordEncoder;\n")
    assert not flows and taint["status"] == "complete"


def test_an_encoder_of_an_unknown_library_keeps_call_target_unresolved():
    flows, taint = _app('@PostMapping("/x") void x(@RequestParam String password) { log.info(encoder.encode(password)); }'
                        'private lib.Hasher encoder;')
    assert "call_target_unresolved" in _reasons(taint)


def test_statically_imported_library_statics_are_modelled():
    flows, taint = _app('@PostMapping("/x") void x(@RequestParam String email) '
                        '{ if (isNotBlank(email)) log.info(valueOf(email)); }',
                        imports="import static java.lang.String.valueOf;\n"
                                "import static org.apache.commons.lang3.StringUtils.isNotBlank;\n")
    assert ("email", ("email",), "log", "C.x") in flows and taint["status"] == "complete"


def test_a_static_import_of_an_unknown_library_keeps_call_target_unresolved():
    _, taint = _app('@PostMapping("/x") void x(@RequestParam String email) { log.info(mask(email)); }',
                    imports="import static lib.Masks.mask;\n")
    assert "call_target_unresolved" in _reasons(taint)


def test_string_utils_defaults_keep_the_value():
    flows, _ = _app('@PostMapping("/x") void x(@RequestParam String email) '
                    '{ log.info(StringUtils.defaultIfBlank(email, "none")); }',
                    imports="import org.apache.commons.lang3.StringUtils;\n")
    assert ("email", ("email",), "log", "C.x") in flows


def test_a_string_utils_call_not_modelled_keeps_call_target_unresolved():
    _, taint = _app('@PostMapping("/x") void x(@RequestParam String email) { log.info(StringUtils.abbreviate(email, 4)); }',
                    imports="import org.apache.commons.lang3.StringUtils;\n")
    assert "call_target_unresolved" in _reasons(taint)


def test_a_jdbc_select_by_the_value_is_a_lookup_and_an_insert_stores_it():
    handlers = ('@PostMapping("/x") void x(@RequestParam String email) '
                '{ jdbc.queryForObject("SELECT id FROM members WHERE email = ?", Long.class, email); }'
                '@PostMapping("/y") void y(@RequestParam String email) '
                '{ jdbc.update("INSERT INTO members(email) VALUES (?)", email); }'
                'private final JdbcTemplate jdbc; C(JdbcTemplate jdbc) { this.jdbc = jdbc; }')
    imports = "import org.springframework.jdbc.core.JdbcTemplate;\n"
    flows, read = _app(handlers, imports=imports)
    _, write = _app(handlers, imports=imports, path="/y")
    assert not read["findings"] and read["status"] == "complete"
    assert [(f["sink"]["kind"], f["sink"]["operation"]) for f in write["findings"]] == [("database", "write")]
    assert flows == {("email", ("email",), "database", "C.y")}


# ----- objects -----
def test_a_nested_record_read_through_a_call_chain_is_an_accessor():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Req req) { log.info(req.user().email()); log.info(req.user().plan()); }',
                        "record Req(Params user) { record Params(String email, String plan) {} }")
    assert ("user.email", ("email",), "log", "C.x") in flows
    assert "call_target_unresolved" not in _reasons(taint)


def test_a_lombok_builder_stores_each_member():
    flows, taint = _app('@PostMapping("/x") User x(@RequestParam String email, @RequestParam String plan) '
                        '{ return User.builder().plan(plan).email(email).build(); }',
                        "@lombok.Builder class User { String email; String plan; }")
    assert ("email", ("email",), "response", "C.x") in flows
    assert "call_target_unresolved" not in _reasons(taint)


def test_a_builder_without_lombok_or_source_keeps_call_target_unresolved():
    _, taint = _app('@PostMapping("/x") User x(@RequestParam String email) { return User.builder().email(email).build(); }',
                    "class User { String email; }")
    assert "call_target_unresolved" in _reasons(taint)


def test_a_hand_written_builder_of_a_nested_class_is_resolved():
    flows, _ = _app('@PostMapping("/x") void x(@RequestParam String email) { log.info(Req.builder().email(email).get()); }',
                    """class Req {
                        static Req.B builder() { return new Req.B(); }
                        static class B { private String email;
                            B email(String email) { return this; }
                            String get() { return "fixed"; } } }""")
    assert not flows       # B.email ignores its argument, get() returns a constant: the call was read, not guessed


def test_storing_a_hash_in_a_member_is_not_an_unread_mutation():
    _, taint = _app('@PostMapping("/x") void x(@RequestParam String password) { new Account().change(password); }',
                    """class Account { private String password;
                        private org.springframework.security.crypto.password.PasswordEncoder encoder;
                        void change(String raw) { this.password = encoder.encode(raw); } }""")
    assert taint["status"] == "complete"


def test_storing_the_value_in_a_member_keeps_object_mutation_unresolved():
    _, taint = _app('@PostMapping("/x") void x(@RequestParam String email) { new Account().change(email); }',
                    "class Account { private String email; void change(String raw) { this.email = raw; } }")
    assert "object_mutation_unresolved" in _reasons(taint)


def test_a_mapstruct_mapper_with_a_target_passes_the_values_through():
    flows, _ = _app('@PostMapping("/x") void x(@RequestParam String email) '
                    '{ User u = new User(); log.info("{}", mapper.fill(u, email)); } private UserMapper mapper;',
                    "class User { String email; }",
                    "@org.mapstruct.Mapper interface UserMapper { String fill(@org.mapstruct.MappingTarget User u, String email); }")
    assert ("email", ("email",), "log", "C.x") in flows


# ----- application events -----
_EVENTS = """record SignedUp(String email) {}
    @org.springframework.stereotype.Component class Welcome {
        private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(Welcome.class);
        @org.springframework.context.event.EventListener void on(SignedUp e) { log.info(e.email()); }
    }"""


def test_a_published_event_reaches_its_listener():
    flows, _ = _app('@PostMapping("/x") void x(@RequestParam String email) { events.publishEvent(new SignedUp(email)); }'
                    'private org.springframework.context.ApplicationEventPublisher events;', _EVENTS)
    assert ("email", ("email",), "log", "Welcome.on") in flows


def test_an_event_of_unknown_type_keeps_call_target_unresolved():
    _, taint = _app('@PostMapping("/x") void x(@RequestParam String email) { events.publishEvent(lib.Events.of(email)); }'
                    'private org.springframework.context.ApplicationEventPublisher events;', _EVENTS)
    assert "call_target_unresolved" in _reasons(taint)


# ----- WebFlux -----
_FLUX = "import reactor.core.publisher.Mono;\nimport org.springframework.web.reactive.function.server.*;\n"


def test_a_functional_route_body_flows_through_a_mono_chain():
    flows, _ = _app('@PostMapping("/x") Mono<String> x(ServerRequest request) { return read(request); }'
                    'Mono<String> read(ServerRequest r) { return r.bodyToMono(SignUp.class)'
                    '.doOnNext(s -> log.info(s.email)).map(s -> s.plan); }',
                    "class SignUp { String email; String plan; }", imports=_FLUX)
    assert ("email", ("email",), "log", "C.read") in flows
    assert ("email", ("email",), "response", "C.x") not in flows


def test_a_mono_built_from_a_supplier_keeps_call_target_unresolved():
    _, taint = _app('@PostMapping("/x") Mono<String> x(@RequestParam String email) { return Mono.fromSupplier(() -> email); }',
                    imports=_FLUX)
    assert "call_target_unresolved" in _reasons(taint)


def test_a_view_of_the_request_is_read_by_key():
    flows, taint = _app('@GetMapping("/x") String x(ServerRequest request) '
                        '{ var headers = request.headers(); log.info(headers.firstHeader("email")); return "ok"; }',
                        imports=_FLUX)
    assert ("email", ("email",), "log", "C.x") in flows
    assert "request_map_unresolved" not in _reasons(taint)


def test_a_model_and_view_is_not_the_json_body():
    flows, taint = _app('@PostMapping("/x") org.springframework.web.servlet.ModelAndView x(@RequestParam String email) '
                        '{ return new org.springframework.web.servlet.ModelAndView("redirect:/y", "e", email); }')
    assert not flows and "response_binding_unresolved" in _reasons(taint)


def test_a_json_body_is_still_the_response():
    flows, _ = _app('@PostMapping("/x") String x(@RequestParam String email) { return email; }')
    assert ("email", ("email",), "response", "C.x") in flows


# ----- filters and exception handlers -----
_SERVLET = "import jakarta.servlet.*;\nimport jakarta.servlet.http.*;\n"


def test_a_filter_that_reads_a_personal_header_gives_a_finding_on_the_api():
    flows, taint = _app('@PostMapping("/x") String x(@RequestParam String email) { return "ok"; }',
                        """class Audit extends org.springframework.web.filter.OncePerRequestFilter {
                            private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(Audit.class);
                            protected void doFilterInternal(HttpServletRequest q, HttpServletResponse r, FilterChain c)
                                    throws ServletException, java.io.IOException {
                                log.info("user {}", q.getHeader("email")); c.doFilter(q, r); } }""",
                        imports=_SERVLET)
    assert ("email", ("email",), "log", "Audit.doFilterInternal") in flows
    assert "filter_not_traced" not in _reasons(taint)


def test_a_filter_that_hands_the_request_to_unread_code_keeps_filter_not_traced():
    _, taint = _app('@PostMapping("/x") String x(@RequestParam String email) { return "ok"; }',
                    """class Audit extends org.springframework.web.filter.OncePerRequestFilter {
                        protected void doFilterInternal(HttpServletRequest q, HttpServletResponse r, FilterChain c)
                                throws ServletException, java.io.IOException { lib.Audit.record(q); c.doFilter(q, r); } }""",
                    imports=_SERVLET)
    assert "filter_not_traced" in _reasons(taint)


def test_a_custom_form_login_filter_reads_the_credentials():
    flows, _ = _app('@PostMapping("/x") String x(@RequestParam String email) { return "ok"; }',
                    """class Login extends org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter {
                        private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(Login.class);
                        public org.springframework.security.core.Authentication attemptAuthentication(
                                HttpServletRequest q, HttpServletResponse r) {
                            log.debug("login {} {}", obtainUsername(q), obtainPassword(q)); return null; } }""",
                    imports=_SERVLET)
    assert ("password", ("password",), "log", "Login.attemptAuthentication") in flows


_ADVICE = """@RestControllerAdvice class Errors {
    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(Errors.class);
    @ExceptionHandler(Missing.class) String missing(Missing e) { log.warn(e.getMessage()); return "missing"; }
    @ExceptionHandler(MethodArgumentNotValidException.class) String invalid(MethodArgumentNotValidException e) {
        return e.getBindingResult().getFieldErrors().stream().map(f -> f.getField() + " " + f.getDefaultMessage())
            .toList().toString(); } }
class Missing extends RuntimeException { Missing(String m) { super(m); } }"""
_ADVICE_IMPORTS = "import org.springframework.web.bind.MethodArgumentNotValidException;\n"


def test_an_exception_built_with_a_personal_value_reaches_the_handler_log():
    flows, taint = _app('@PostMapping("/x") String x(@RequestParam String email) { throw new Missing("no " + email); }',
                        _ADVICE, imports=_ADVICE_IMPORTS)
    assert ("email", ("email",), "log", "Errors.missing") in flows
    assert taint["status"] == "complete"


def test_field_names_and_default_messages_of_validation_errors_are_not_values():
    flows, taint = _app('@PostMapping("/x") String x(@jakarta.validation.Valid @RequestBody Req r) { return "ok"; }',
                        _ADVICE, "class Req { String email; }", imports=_ADVICE_IMPORTS)
    assert not flows and taint["status"] == "complete"


def test_a_handler_that_hands_the_exception_to_unread_code_keeps_the_reason():
    _, taint = _app('@PostMapping("/x") String x(@RequestParam String email) { throw new Missing(email); }',
                    _ADVICE.replace("log.warn(e.getMessage());", "lib.Report.send(e, lib.Report.now());"),
                    imports=_ADVICE_IMPORTS)
    assert "exception_handler_not_traced" in _reasons(taint)


def test_a_specific_handler_shadows_the_generic_one():
    advice = _ADVICE.replace("log.warn(e.getMessage()); return \"missing\";", "return \"missing\";") + """
    @RestControllerAdvice class Fallback {
        private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(Fallback.class);
        @ExceptionHandler(Exception.class) String any(Exception e) { log.error(e.getMessage()); return "error"; } }"""
    flows, taint = _app('@PostMapping("/x") String x(@RequestParam String email) { throw new Missing(email); }',
                        advice, imports=_ADVICE_IMPORTS)
    assert not flows and taint["status"] == "complete"
    flows, _ = _app('@PostMapping("/x") String x(@RequestParam String email) { throw new IllegalStateException(email); }',
                    advice, imports=_ADVICE_IMPORTS)
    assert ("email", ("email",), "log", "Fallback.any") in flows


def test_a_branch_guarded_by_a_parameter_given_null_is_skipped():
    flows, _ = _app('@PostMapping("/x") void x(@RequestParam String email) { note(null, email); note("k", "fixed"); }'
                    'void note(String key, String value) { if (key != null) log.info(value); }')
    assert not flows
    flows, _ = _app('@PostMapping("/x") void x(@RequestParam String email) { note("k", email); }'
                    'void note(String key, String value) { if (key != null) log.info(value); }')
    assert ("email", ("email",), "log", "C.note") in flows


def test_a_binding_error_shows_a_field_only_a_non_empty_value_can_fail():
    advice = _ADVICE.replace('return e.getBindingResult()', 'log.warn(e.getMessage()); return e.getBindingResult()')
    flows, _ = _app('@PostMapping("/x") String x(@jakarta.validation.Valid @RequestBody Req r) { return "ok"; }',
                    advice, "class Req { @jakarta.validation.constraints.Email String email; "
                            "@jakarta.validation.constraints.NotBlank String phone; }", imports=_ADVICE_IMPORTS)
    assert ("email", ("email",), "log", "Errors.invalid") in flows
    assert not any(flow[0] == "phone" for flow in flows)


# ----- @InitBinder field lists: form binding only, read or kept with a reason -----
_FORM = "class Form { String email; String phone; }"
_BINDER = "@InitBinder{names} void bind(org.springframework.web.bind.WebDataBinder binder) {{ {body} }}"
_LOGS = "{ log.info(f.email); log.info(f.phone); }"


def _bound(binder_names: str, body: str, parameter: str = "Form f", *types: str):
    handler = _BINDER.format(names=binder_names, body=body) + f'\n@PostMapping("/x") void x({parameter}) ' + _LOGS
    flows, taint = _app(handler, _FORM, *types)
    return {flow[0] for flow in flows if flow[3] == "C.x"}, _reasons(taint)


def test_an_allowed_field_list_keeps_only_those_form_fields():
    fields, _ = _bound("", 'binder.setAllowedFields("email", "id");')
    assert fields == {"email"}


def test_a_disallowed_field_is_not_a_form_source():
    fields, _ = _bound("", 'binder.setDisallowedFields("phone");')
    assert fields == {"email"}


def test_a_binder_named_for_another_attribute_does_not_apply():
    assert _bound('("other")', 'binder.setAllowedFields("email");')[0] == {"email", "phone"}
    assert _bound('("form")', 'binder.setAllowedFields("email");')[0] == {"email"}


def test_a_request_body_ignores_the_binder_field_list():
    fields, _ = _bound("", 'binder.setAllowedFields("email");', "@RequestBody Form f")
    assert fields == {"email", "phone"}


def test_an_advice_binder_applies_only_to_the_controllers_it_takes():
    advice = ('@org.springframework.web.bind.annotation.ControllerAdvice{scope} class Binders {{ @InitBinder void '
              'bind(org.springframework.web.bind.WebDataBinder b) {{ b.setAllowedFields("email"); }} }}')
    handler = '@PostMapping("/x") void x(Form f) ' + _LOGS
    flows, _ = _app(handler, _FORM, advice.format(scope=""))
    assert {flow[0] for flow in flows} == {"email"}
    flows, _ = _app(handler, _FORM, advice.format(scope='(basePackages = "other")'))
    assert {flow[0] for flow in flows} == {"email", "phone"}


def test_a_binder_list_that_is_not_read_keeps_every_field_with_a_reason():
    for body in ('binder.setAllowedFields(FIELDS);', 'configure(binder);',
                 'if (binder.getTarget() instanceof String) binder.setAllowedFields("email");',
                 'if ("a".equals(binder.getObjectName())) binder.setDisallowedFields("phone"); '
                 'else binder.setDisallowedFields("id");',
                 'if (binder.getTarget() == null) return; binder.setDisallowedFields("phone");',
                 'for (String f : new String[]{"phone"}) binder.setDisallowedFields(f);',
                 'try { binder.setDisallowedFields("phone"); } catch (RuntimeException e) { }'):
        fields, reasons = _bound("", body)
        assert fields == {"email", "phone"}, body
        assert "init_binder_unresolved" in reasons, body


def test_a_binder_list_is_read_as_spring_applies_it():
    for body, expected in (
            ('binder.setDisallowedFields("phone"); binder.setDisallowedFields("id");', {"email", "phone"}),
            ('binder.setDisallowedFields("id"); // binder.setDisallowedFields("phone");\n', {"email", "phone"}),
            ('binder.setAllowedFields("e*");', {"email"}),
            ('binder.setDisallowedFields("PHONE");', {"email"})):
        fields, reasons = _bound("", body)
        assert fields == expected, body
        assert "init_binder_unresolved" not in reasons, body


# ----- request data read by key: a headers object, a map read out of a map body -----
def test_a_request_headers_object_is_read_by_key():
    flows, taint = _app('@PostMapping("/x") void x(@RequestHeader org.springframework.http.HttpHeaders headers) '
                        '{ log.info(headers.getFirst("X-User-Email")); }')
    assert {flow[0] for flow in flows} == {"X-User-Email"}
    assert taint["status"] == "complete", taint


def test_a_map_read_out_of_a_map_body_is_read_by_key():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Map<String, Object> body) { '
                        'Map<String, String> user = (Map<String, String>) body.get("user"); log.info(user.get("email")); }')
    assert {flow[0] for flow in flows} == {"email"}
    assert taint["status"] == "complete", taint


_EMAIL = ("email", ("email",), "log", "C.x")
_DTO = "class Dto { String email; String nick; }"


# ----- map entries: a key and a value -----
def test_map_for_each_binds_the_key_and_the_value_apart():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d) { Map<String, String> m = new HashMap<>(); '
                        'm.put("e", d.email); m.forEach((k, v) -> log.info(k)); }', _DTO)
    assert not flows and taint["status"] == "complete", taint
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d) { Map<String, String> m = new HashMap<>(); '
                        'm.put("e", d.email); m.forEach((k, v) -> log.info(v)); }', _DTO)
    assert flows == {_EMAIL} and taint["status"] == "complete", taint


def test_a_key_put_without_a_literal_may_be_either():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d) { Map<String, String> m = new HashMap<>(); '
                        'm.put(d.email, "v"); m.forEach((k, v) -> log.info(k)); }', _DTO)
    assert flows == {_EMAIL} and taint["status"] == "complete", taint


# ----- loops -----
def test_a_loop_carries_a_value_through_several_locals():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d) { String prev = ""; String cur = ""; '
                        'for (int i = 0; i < 3; i++) { log.info(prev); prev = cur; cur = d.email; } }', _DTO)
    assert flows == {_EMAIL} and taint["status"] == "complete", taint


def test_a_loop_that_does_not_settle_within_the_bound_is_partial():
    names = [f"v{index}" for index in range(12)]
    declared = " ".join(f'String {name} = "";' for name in names)
    shifted = " ".join(f"{a} = {b};" for a, b in zip(names, names[1:]))
    _, taint = _app(f'@PostMapping("/x") void x(@RequestBody Dto d) {{ {declared} '
                    f'while (d.nick != null) {{ log.info({names[0]}); {shifted} {names[-1]} = d.email; }} }}', _DTO)
    assert taint["status"] == "partial" and "analysis_limit" in _reasons(taint), taint


# ----- try / catch / finally -----
def test_a_catch_block_sees_what_the_try_had_not_yet_replaced():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d) { String x = d.email; '
                        'try { Integer.parseInt(d.nick); x = "safe"; } catch (Exception e) { log.info(x); } }', _DTO)
    assert flows == {_EMAIL} and taint["status"] == "complete", taint


def test_a_catch_block_sees_what_the_try_assigned_before_it_threw():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d) { String x = ""; '
                        'try { if (d.nick != null) { x = d.email; Integer.parseInt(d.nick); x = ""; } } '
                        'catch (Exception e) { log.info(x); } }', _DTO)
    assert flows == {_EMAIL} and taint["status"] == "complete", taint


def test_a_finally_block_sees_the_state_an_exception_leaves():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d) { String x = d.email; '
                        'try { Integer.parseInt(d.nick); x = "safe"; } finally { log.info(x); } }', _DTO)
    assert flows == {_EMAIL} and taint["status"] == "complete", taint


def test_code_after_a_finally_runs_only_when_the_try_completed():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d) { String x = d.email; '
                        'try { x = "safe"; Integer.parseInt(d.nick); } finally { log.info("done"); } log.info(x); }', _DTO)
    assert not flows and taint["status"] == "complete", taint


# ----- lambdas: what they write outside, and lambdas held in locals -----
def test_what_a_lambda_adds_to_an_outer_list_reaches_the_frame():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d) { List<String> acc = new ArrayList<>(); '
                        'List.of(1, 2).forEach(i -> acc.add(d.email)); log.info("{}", acc); }', _DTO)
    assert flows == {_EMAIL} and taint["status"] == "complete", taint


def test_a_lambda_held_in_a_local_runs_where_it_is_called():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d) { List<String> acc = new ArrayList<>(); '
                        'Runnable r = () -> acc.add(d.email); r.run(); log.info("{}", acc); }', _DTO)
    assert flows == {_EMAIL} and taint["status"] == "complete", taint


def test_a_lambda_held_in_a_local_has_not_run_before_it_is_called():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d) { List<String> acc = new ArrayList<>(); '
                        'Runnable r = () -> acc.add(d.email); log.info("{}", acc); r.run(); }', _DTO)
    assert not flows and taint["status"] == "complete", taint


def test_a_function_held_in_a_local_is_called_with_its_arguments():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d) { '
                        'java.util.function.Function<String, String> f = s -> s.trim(); '
                        'java.util.function.Supplier<String> g = () -> d.nick; '
                        'log.info(f.apply(d.email)); log.info(f.apply(g.get())); }', _DTO)
    assert flows == {_EMAIL} and taint["status"] == "complete", taint


def test_a_lambda_handed_on_from_a_local_may_run_there():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d) { List<String> acc = new ArrayList<>(); '
                        'Runnable r = () -> acc.add(d.email); exec.execute(r); log.info("{}", acc); } '
                        'private java.util.concurrent.Executor exec;', _DTO)
    assert _EMAIL in flows, taint


_ASSIGNED = {
    "if_else": 'Runnable task; if (d.nick != null) task = () -> log.info(d.email); '
               'else task = () -> log.warn(d.email); task.run();',
    "one_branch": 'Runnable task = null; if (d.nick != null) task = () -> log.info(d.email); task.run();',
    "switch": 'Runnable task = () -> {}; switch (d.nick) { case "a": task = () -> log.info(d.email); break; '
              'default: break; } task.run();',
    "try": 'Runnable task = () -> {}; try { task = () -> log.info(d.email); Integer.parseInt(d.nick); } '
           'catch (Exception e) { } task.run();',
    "loop_then_call": 'Runnable task = () -> {}; for (int i = 0; i < 3; i++) { task = () -> log.info(d.email); } '
                      'task.run();',
    "loop_call_first": 'Runnable task = () -> {}; for (int i = 0; i < 3; i++) { task.run(); '
                       'task = () -> log.info(d.email); }',
    "block_local": 'Runnable task = () -> {}; if (d.nick != null) { String e = d.email; task = () -> log.info(e); } '
                   'task.run();',
    "stored_in_field": 'Runnable task; if (d.nick != null) task = () -> log.info(d.email); else task = () -> {}; '
                       'this.held = task;',
    "straight_to_field": 'this.held = () -> log.info(d.email);',
}


@pytest.mark.parametrize("body", _ASSIGNED.values(), ids=_ASSIGNED.keys())
def test_a_lambda_assigned_to_a_local_runs_from_every_path_that_may_hold_it(body):
    # each lambda a join may leave in the local runs where it is called; one stored where it is not followed (a
    # field) runs there
    flows, taint = _app(f'@PostMapping("/x") void x(@RequestBody Dto d) {{ {body} }} private Runnable held;', _DTO)
    assert flows == {_EMAIL} and taint["status"] == "complete", taint


def test_a_lambda_assigned_to_a_local_and_never_called_gives_no_flow():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d) { Runnable task; '
                        'task = () -> log.info(d.email); }', _DTO)
    assert not flows and taint["status"] == "complete", taint


def test_an_array_element_written_in_a_lambda_is_kept():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d) { String[] h = {""}; '
                        'List.of(1).forEach(i -> h[0] = d.email); log.info(h[0]); }', _DTO)
    assert flows == {_EMAIL} and taint["status"] == "complete", taint


def test_an_array_held_by_another_local_keeps_object_mutation_unresolved():
    _, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d, @RequestParam String[] tags) '
                    '{ String[] h = tags; h[0] = d.email; log.info(tags[0]); }', _DTO)
    assert "object_mutation_unresolved" in _reasons(taint)


def test_a_value_set_on_a_holder_in_if_present_is_not_dropped():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Dto d) { '
                        'java.util.concurrent.atomic.AtomicReference<String> r = new java.util.concurrent.atomic.AtomicReference<>(); '
                        'Optional.ofNullable(d.email).ifPresent(v -> r.set(v)); log.info(r.get()); }', _DTO)
    assert _EMAIL in flows or taint["status"] == "partial", taint


# ----- Jackson: an ignored field bound through an annotated setter -----
_JACKSON = "import com.fasterxml.jackson.annotation.*;\n"


def test_an_ignored_field_with_an_annotated_setter_is_still_a_request_field():
    flows, taint = _app('@PostMapping("/x") void x(@RequestBody Hidden d) { log.info(d.getEmail()); }',
                        'class Hidden { @JsonIgnore String email; String nick; '
                        '@JsonProperty("email") public void setEmail(String e) { this.email = e; } '
                        'public String getEmail() { return email; } }', imports=_JACKSON)
    assert flows == {_EMAIL} and taint["status"] == "complete", taint


def test_an_ignored_field_without_an_annotated_accessor_is_not_a_request_field():
    flows, _ = _app('@PostMapping("/x") void x(@RequestBody Hidden d) { log.info(d.email); log.info(d.nick); }',
                    'class Hidden { @JsonIgnore String email; String nick; '
                    'public void setEmail(String e) { this.email = e; } }', imports=_JACKSON)
    assert _EMAIL not in flows
