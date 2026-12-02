"""Regression cases for supported privacy flow and sources of false positives."""

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan.spring_boot.java_mapping import _parse_classes
from sade_code_worker.scan.spring_boot.analyzer import _call_targets
from sade_code_worker.scan.spring_boot.privacy_flows import PrivacyFlows


def _analyze(members: str) -> dict:
    source = """
        package fixture;
        import com.fasterxml.jackson.annotation.JsonProperty;
        import org.slf4j.Logger;
        import org.springframework.web.bind.annotation.*;
        @RestController class Api {
            private Logger log;
    """ + members + "}"
    snapshot = SourceSnapshot("fixture/shop", "https://example.test/fixture/shop", "a" * 40, None, {
        "src/main/java/fixture/Api.java": source,
    })
    classes, issues = _parse_classes(snapshot)
    assert not issues
    owner = classes[(".", "fixture.Api")]
    rules = {"custom_rules": [{"type_id": "email", "mode": "field", "names": ["contact"], "enabled": True}]}
    flows = PrivacyFlows(classes, lambda o, m, call, module: _call_targets(classes, {module}, o, m, call, {}), {}, rules)
    return {name: flows.run(None, owner, methods[0], owner.module) for name, methods in owner.methods.items()
            if any(annotation == "PostMapping" for annotation, *_ in methods[0].annotations)}


def _sinks(report: dict) -> set[str]:
    return {finding["sink"]["kind"] for finding in report["findings"]}


def test_short_circuit_ignores_unreachable_logs_and_keeps_reachable_calls():
    reports = _analyze("""
        @PostMapping void never(@RequestParam String email) {
            boolean skipOne = false && write(email);
            boolean skipTwo = !(false) || write(email);
            if (false && write(email)) { write(email); }
            if (/* disabled */ false) { write(email); }
        }
        @PostMapping void always(@RequestParam String email) {
            boolean evaluated = true && write(email);
        }
        @PostMapping void sometimes(@RequestParam String email, @RequestParam boolean enabled) {
            boolean evaluated = enabled && write(email);
        }
        private boolean write(String value) { log.info("{}", value); return true; }
    """)
    assert reports["never"] == {"status": "complete", "findings": [], "unresolved": []}
    assert _sinks(reports["always"]) == {"log"}
    assert _sinks(reports["sometimes"]) == {"log"}


def test_jackson_write_only_applies_to_json_serialization_boundary():
    reports = _analyze("""
        record Payload(@JsonProperty(access = JsonProperty.Access.WRITE_ONLY) String email) {}
        record Reply(@JsonProperty(access = JsonProperty.Access.WRITE_ONLY) String secret) {}
        record Visible(String contact) {}
        @PostMapping Payload echo(@RequestBody Payload input) {
            log.info("{}", input.email());
            return input;
        }
        @PostMapping Visible copy(@RequestBody Payload input) {
            return new Visible(input.email());
        }
        @PostMapping Reply hidden(@RequestBody Payload input) {
            return new Reply(input.email());
        }
        @PostMapping(produces = "application/xml") Payload xml(@RequestBody Payload input) {
            return input;
        }
    """)
    assert _sinks(reports["echo"]) == {"log"}
    assert _sinks(reports["copy"]) == {"response"}
    assert reports["hidden"] == {"status": "complete", "findings": [], "unresolved": []}
    assert _sinks(reports["xml"]) == {"response"}


def test_review_status_and_local_redaction_depend_on_evidence():
    reports = _analyze("""
        @PostMapping String masked(@RequestParam String email) { return maskEmail(email); }
        @PostMapping String forwarded(@RequestParam String email) { return redactEmail(email); }
        @PostMapping String unknown(@RequestParam String email) { return External.maskEmail(email); }
        @PostMapping String noContact(@RequestParam String sku) { return sku; }
        private String maskEmail(String value) { return "masked"; }
        private String maskEmail(int code) { return "code"; }
        private String redactEmail(String value) { return value; }
    """)
    assert reports["masked"] == {"status": "complete", "findings": [], "unresolved": []}
    assert _sinks(reports["forwarded"]) == {"response"}
    assert reports["unknown"] == {"status": "partial", "findings": [], "unresolved": ["call_target_unresolved"]}
    assert reports["noContact"] == {"status": "not_analyzed", "findings": [], "unresolved": []}


def test_compound_request_field_names_are_sources_and_flags_are_not():
    reports = _analyze("""
        record ChangeEmail(String newEmail, String ownerPhone, Boolean emailVerified, String phoneCountryCode,
                           String fileName, long userPhoneCount) {}
        record Owner(String ownerContact) {}
        @PostMapping void change(@RequestBody ChangeEmail body) {
            log.info("{} {} {} {} {} {}", body.newEmail(), body.ownerPhone(), body.emailVerified(), body.phoneCountryCode(),
                     body.fileName(), body.userPhoneCount());
        }
        @PostMapping void param(@RequestParam String mobileNo, @RequestParam boolean emailEnabled) {
            log.info("{} {}", mobileNo, emailEnabled);
        }
        @PostMapping void saved(@RequestBody Owner owner) { log.info("{}", owner.ownerContact()); }
    """)
    assert sorted((f["source"]["field"], tuple(f["source"]["types"])) for f in reports["change"]["findings"]) == [
        ("newEmail", ("email",)), ("ownerPhone", ("phone",))]
    assert [(f["source"]["field"], f["source"]["types"]) for f in reports["param"]["findings"]] == [("mobileNo", ["phone"])]
    # the saved rule names `contact` (email): ownerContact counts through the same word match
    assert [(f["source"]["field"], f["source"]["types"]) for f in reports["saved"]["findings"]] == [("ownerContact", ["email"])]
