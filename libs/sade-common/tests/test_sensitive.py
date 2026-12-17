"""sade_common.sensitive: the one set of sensitive data rules (docs/SENSITIVE_RULES.md). All values are made up."""
import copy
import json
import pathlib
import re

import pytest

from sade_common import sensitive

CASES = pathlib.Path(__file__).parents[3] / "fixtures" / "sensitive" / "cases.yaml"


def test_builtin_has_the_19_types_and_each_field_name_means_one_type():
    doc = sensitive.builtin()
    assert len(doc["types"]) == 19
    assert sensitive.type_ids()[:3] == ["name", "email", "phone"]
    keys = {}
    for t in doc["types"]:
        for name in t["fields"]:
            assert keys.setdefault(sensitive.name_key(name), t["id"]) == t["id"]


@pytest.mark.parametrize("name", ["phoneNumber", "phone_number", "phone-number", "PHONE NUMBER", "phonenumber",
                                  "PhoneNumber", "phone.number"])
def test_one_field_name_comparison(name):
    assert sensitive.name_key(name) == "phonenumber"


def test_effective_without_saved_rules_is_the_builtin_types():
    rules = sensitive.effective(None)
    assert rules.enabled == frozenset(sensitive.type_ids())
    assert rules.field_types("emailAddress") == {"email"}
    assert rules.value_types("010-1234-5678") == {"phone"}
    assert rules.version.startswith("sha256:") and rules.skipped == ()


def test_the_version_follows_the_rules():
    base = sensitive.effective(None)
    all_on = {"enabled_types": sensitive.type_ids(), "custom_rules": []}
    assert sensitive.effective(all_on).version == base.version  # the migration's version 1 is the same ruleset
    off = sensitive.effective({"enabled_types": sensitive.type_ids()[1:], "custom_rules": []})
    rule = sensitive.effective({**all_on, "custom_rules": [{"type_id": "secret", "mode": "field", "names": ["x"]}]})
    assert len({base.version, off.version, rule.version}) == 3
    assert "name" not in off.enabled and off.field_types("fullName") == frozenset()


def test_saved_rules_join_the_builtin_types():
    rules = sensitive.effective({"enabled_types": sensitive.type_ids(), "custom_rules": [
        {"type_id": "secret", "mode": "field", "names": ["internalCode"], "enabled": True},
        {"type_id": "account_number", "mode": "value", "pattern": r"ACC-\d{8}", "enabled": True},
        {"type_id": "passport", "mode": "field", "names": ["pp"], "enabled": False},
        {"type_id": "nope", "mode": "field", "names": ["n"], "enabled": True},
    ]})
    assert rules.field_types("internal_code") == {"secret"} and rules.field_types("pp") == frozenset()
    assert rules.value_types("ACC-00007731") == {"account_number"}
    assert rules.value_types("see ACC-00007731") == set()  # a saved value rule matches the whole value
    assert rules.value_types("2.5", search=False) == set()
    reasons = {(s["rule"], tuple(s["engines"])) for s in rules.skipped}
    assert reasons == {("rule_2", ("code_scan",)), ("rule_4", ("code_scan", "csv_upload", "syslog", "kafka"))}


def test_user_types_are_the_field_names_people_declared():
    base = sensitive.effective(None)
    assert base.user_types("name") == frozenset() and base.user_names == {}
    rules = sensitive.effective({"custom_rules": [
        {"type_id": "name", "mode": "field", "names": ["name"]},              # a built-in name of the same type
        {"type_id": "email", "mode": "field", "names": ["mailbox"]},
        {"type_id": "phone", "mode": "field", "names": ["fax"], "enabled": False},
        {"type_id": "email", "mode": "value", "pattern": r"MAIL-\d{4}"}],
        "builtin_overrides": {"builtin:name:field": {"names": [*sensitive.field_names("name"), "title"]}}})
    assert rules.user_types("name") == {"name"} and rules.user_types("Mail_Box") == {"email"}
    assert rules.user_types("title") == {"name"}                              # added to the built-in rule
    assert rules.user_types("fullName") == frozenset()                        # a bundled name re-listed there
    assert rules.user_types("fax") == frozenset() and rules.user_types("userEmail") == frozenset()
    assert rules.field_types("name") == base.field_types("name")
    off = sensitive.effective({"enabled_types": sensitive.type_ids()[1:],
                               "custom_rules": [{"type_id": "name", "mode": "field", "names": ["name"]}]})
    assert off.user_types("name") == frozenset()


def test_a_declared_builtin_name_changes_the_version_and_other_versions_stay():
    base = sensitive.effective(None)
    declared = sensitive.effective({"custom_rules": [{"type_id": "name", "mode": "field", "names": ["name"]}]})
    assert declared.types == base.types and declared.version != base.version   # scans now report it as declared
    new_name = {"custom_rules": [{"type_id": "email", "mode": "field", "names": ["mailbox"]}]}
    types = copy.deepcopy(base.types)
    next(t for t in types if t["id"] == "email")["fields"].append("mailbox")
    assert sensitive.effective(new_name).version == sensitive._hash(
        {"schema": sensitive.SCHEMA, "normalize": sensitive.NORMALIZE, "types": list(types)})


def test_builtin_field_override_replaces_names_and_restore_recovers_the_original_version():
    base = sensitive.effective(None)
    rules = sensitive.effective({"builtin_overrides": {"builtin:birth_date:field": {"names": ["birth_record"]}},
                                 "custom_rules": [{"type_id": "email", "mode": "field", "names": ["mailbox"]}]})
    assert rules.field_types("birth_record") == {"birth_date"}
    assert rules.field_types("dob") == frozenset()
    assert rules.field_types("mailbox") == {"email"}
    assert rules.version != base.version
    assert sensitive.effective({"builtin_overrides": {}}).version == base.version
    assert "dob" in sensitive.field_names("birth_date")  # the bundled defaults were not mutated


def test_builtin_value_override_replaces_pattern_keeps_boundaries_and_removes_stale_optimization():
    rules = sensitive.effective({"builtin_overrides": {"builtin:email:value": {"pattern": r"MAIL-\d{4}"}}})
    assert "email" in rules.value_types("message MAIL-1234 received")
    assert "email" not in rules.value_types("person@example.com")
    assert "email" not in rules.value_types("xMAIL-1234")


def test_builtin_value_override_preserves_its_validator():
    rules = sensitive.effective({"builtin_overrides": {"builtin:card_number:value": {"pattern": r"(?P<c>4\d{15})"}}})
    rule = next(v for v in rules.value_rules if v.type_id == "card_number")
    assert rule.pattern == r"(?P<c>4\d{15})"
    assert rule.validator == "card_luhn"
    assert rule.hit("4111111111111111")
    assert not rule.hit("4111111111111112")


@pytest.mark.parametrize("overrides", [
    {"builtin:nope:field": {"names": ["x"]}},
    {"builtin:email:field": {"names": []}},
    {"builtin:email:value": {"pattern": "(a+)+$"}},
    {"builtin:card_number:value": {"pattern": r"4\d{15}"}},
    {"builtin:card_number:value": {"pattern": r"(?P<c>4\d{15})|x"}},
    {"builtin:email:value": {"pattern": r"(?i)[a-z]+@corp\.com"}},  # a global flag after the boundary is a re.error
    {"builtin:phone:value": {"pattern": r"\d*"}},  # matches every text
])
def test_invalid_builtin_overrides_are_rejected(overrides):
    with pytest.raises(ValueError):
        sensitive.clean_builtin_overrides(overrides)


def test_builtin_value_override_alternatives_all_keep_the_boundary():
    pattern = r"010-\d{4}-\d{4}|02-\d{3}-\d{4}"
    rules = sensitive.effective({"builtin_overrides": {"builtin:phone:value": {"pattern": pattern}}})
    rule = next(r for r in rules.value_rules if r.type_id == "phone")
    for text, expect in [("call 02-123-4567 now", True), ("010-1234-5678", True),
                         ("x1902-123-4567", False), ("010-1234-56789", False)]:
        assert rule.hit(text) is expect, text
        assert (re.search(rule.vrl_regex, text) is not None) is expect, text


def test_builtin_value_override_accepts_a_scoped_flag():
    rules = sensitive.effective({"builtin_overrides": {"builtin:email:value": {"pattern": r"(?i:[a-z]+)@corp\.com"}}})
    assert "email" in rules.value_types("to ME@corp.com")


def test_default_builtin_values_round_trip_without_creating_overrides():
    defaults = sensitive.builtin_rule_defaults()
    assert defaults["builtin:birth_date:field"]["names"] == sensitive.field_names("birth_date")
    values = {rid: {k: rule[k] for k in ("names", "pattern", "enabled")} for rid, rule in defaults.items()}
    assert sensitive.clean_builtin_overrides(values) == {}


def test_code_worker_config_carries_builtin_field_replacements():
    config, _ = sensitive.code_worker_config({"custom_rules": [], "builtin_overrides": {
        "builtin:birth_date:field": {"names": ["birth_record"]}}})
    assert config["rules"] == [{"id": "builtin:birth_date", "type": "birth_date", "mode": "builtin",
                                "names": ["birth_record"], "pattern": "", "path": "", "api": "*",
                                "location": "any", "enabled": True}]


@pytest.mark.parametrize("pattern", [r"\d{6}-\d{7}", r"[A-Z]{2}\d{6}", r"(?i)acc-\d{4}", r"a\/b", r"[\w-]+", r"^ACC\d{4}$"])
def test_patterns_both_engines_read_the_same_way(pattern):
    assert sensitive.compile_pattern(pattern).pattern == pattern


@pytest.mark.parametrize("pattern", [
    r"ab\Z",          # Rust has no \Z: vector would not load the transform
    r"a{,3}",         # Rust: a compile error
    r"a{x}",
    "[[]",            # Rust: nested class
    "[[:alpha:]]",    # Rust: a POSIX class; Python: the characters [ : a l p h
    "[a&&b]",         # Rust: intersection
    "[a~~b]",
    r"\<word",        # Rust: start of word; Python: <
    r"(?x)a b",       # Rust also drops spaces inside [...]
    "[]a]",
])
def test_patterns_the_engines_read_differently_are_refused(pattern):
    with pytest.raises(ValueError):
        sensitive.compile_pattern(pattern)


def test_the_unbounded_grammar_is_still_refused():
    for pattern in (r"(a+)+", r"(?=a)", r"(a)\1", r"\d+\.\d+"):
        with pytest.raises(ValueError):
            sensitive.compile_pattern(pattern)


def test_builtin_value_patterns_have_no_look_around():
    for t in sensitive.builtin()["types"]:
        for v in t["values"]:
            assert "(?<" not in v["pattern"].replace("(?P<", "") and "(?=" not in v["pattern"] and "(?!" not in v["pattern"]


@pytest.mark.parametrize("value,expect", [
    ("4111 1111 1111 1111", True), ("4111 1111 1111 1112", False), ("900101-1234567", False),  # RRN shape
])
def test_card_luhn(value, expect):
    rule = next(r for r in sensitive.effective(None).value_rules if r.validator == "card_luhn")
    assert rule.hit(value) is expect


@pytest.mark.parametrize("value,expect", [("000229-3234567", True), ("010229-3234567", False), ("901301-1234567", False)])
def test_kr_birth_date(value, expect):
    rule = next(r for r in sensitive.effective(None).value_rules if r.type_id == "rrn")
    assert rule.hit(value) is expect


def test_vrl_regex_consumes_the_boundary_instead_of_looking_around():
    rule = next(r for r in sensitive.effective(None).value_rules if r.type_id == "phone")
    assert rule.vrl_regex.startswith("(?:^|[^\\d+])") and rule.vrl_regex.endswith("(?:[^\\d]|$)")
    assert re.search(rule.vrl_regex, "call 02-123-4567 now")


def test_code_worker_config_carries_field_rules_and_lists_value_rules():
    config, skipped = sensitive.code_worker_config({"enabled_types": ["email"], "custom_rules": [
        {"type_id": "email", "mode": "field", "names": ["mailbox"], "pattern": None, "enabled": True},
        {"type_id": "email", "mode": "value", "names": [], "pattern": r"x\d", "enabled": False}]})
    assert config["enabled_types"] == ["email"]
    assert config["rules"][0] == {"id": "rule_1", "type": "email", "mode": "field", "names": ["mailbox"], "path": "",
                                  "pattern": "", "api": "*", "location": "any", "enabled": True}
    assert config["rules"][1]["mode"] == "value" and config["rules"][1]["pattern"] == r"x\d"
    assert [s["rule"] for s in skipped] == ["rule_2"]


def test_impact_overrides_are_checked_and_leave_the_ruleset_alone():
    base = {"enabled_types": sensitive.type_ids(), "custom_rules": []}
    assert sensitive.impact_overrides(base, strict=True) == {}  # a payload saved before impacts
    saved = {**base, "impacts": {"email": "high", "name": "low"}}
    assert sensitive.impact_overrides(saved, strict=True) == {"email": "high", "name": "low"}
    assert sensitive.effective(saved).version == sensitive.effective(base).version  # detection is unchanged
    defaults = sensitive.default_impacts()
    assert defaults["rrn"] == defaults["password"] == "high" and defaults["email"] == "medium"
    for wrong in ({"nope": "high"}, {"email": "critical"}, ["email"]):
        with pytest.raises(ValueError):
            sensitive.impact_overrides({**base, "impacts": wrong}, strict=True)
    assert sensitive.impact_overrides({**base, "impacts": {"nope": "high", "email": "x", "rrn": "low"}}) == {"rrn": "low"}


def test_every_builtin_type_has_cases():
    """A type added to builtin.json without cases in fixtures/sensitive/cases.yaml fails here (CI)."""
    yaml = pytest.importorskip("yaml")
    doc = yaml.safe_load(CASES.read_text(encoding="utf-8"))
    for t in sensitive.builtin()["types"]:
        spec = doc["types"].get(t["id"])
        assert spec and spec.get("fields") and spec.get("no_fields"), f"{t['id']}: add field cases to cases.yaml"
        if t["values"]:
            assert spec.get("values") and spec.get("no_values"), f"{t['id']}: add value cases to cases.yaml"
    assert set(doc["types"]) == set(sensitive.type_ids()), "cases.yaml names a type builtin.json does not have"
    cases = sensitive.expand_cases(doc)
    assert {c.group for c in cases} == {"builtin", "custom"}
    json.dumps([c.expect for c in cases])  # plain data


# ---- compound taint-source names (Ruleset.source_types) --------------------------------------------------------


def test_name_words_split_every_naming_style():
    assert sensitive.name_words("newEmail") == ("new", "email")
    assert sensitive.name_words("OwnerEmail") == ("owner", "email")
    assert sensitive.name_words("phone_number") == ("phone", "number")
    assert sensitive.name_words("mobile-no") == ("mobile", "no")
    assert sensitive.name_words("HTTPServerAddr") == ("http", "server", "addr")
    assert sensitive.name_words("address2") == ("address", "2")


def test_compound_names_match_the_rule_words_they_end_with():
    rules = sensitive.effective(None)
    for name in ("newEmail", "ownerEmail", "emailAddress", "userEmailAddr", "billingEmails", "confirm_email"):
        assert rules.source_types(name) == {"email"}, name
    for name in ("userPhone", "phoneNumber", "phone_no", "mobileNo", "ownerMobileNumber", "contact-phone", "phone2"):
        assert rules.source_types(name) == {"phone"}, name
    assert rules.source_types("newPassword") == {"password"}
    assert rules.source_types("userBirthday") == {"birth_date"}
    assert rules.source_types("billingAddress") == {"address"}
    assert rules.source_types("webhookSecret") == {"secret"}


def test_compound_names_that_change_the_meaning_are_not_personal():
    rules = sensitive.effective(None)
    for name in ("emailVerified", "phoneCountryCode", "emailSentAt", "emailCount", "emailEnabled", "emailExists",
                 "maskedPhone", "passwordHash", "emailDomain", "emailTemplate", "emailId", "phoneType", "emailStatus",
                 "verificationCode", "isMobile", "mobileApp", "ipAddress", "remoteAddress", "walletAddress",
                 "emailToken", "mustChangePassword", "emailSubject"):
        assert rules.source_types(name) == frozenset(), name
    # a bare `name`, ci, di and pan only count as the exact field name
    for name in ("userName", "fileName", "productName", "buildCi", "runDi", "cardPan"):
        assert rules.source_types(name) == frozenset(), name
    # a declared boolean or number is a flag, count or id, never the value
    for declared in ("boolean", "Boolean", "java.lang.Integer", "long", "number", "integer"):
        assert rules.source_types("newEmail", declared) == frozenset(), declared
    assert rules.source_types("newEmail", "String") == {"email"}


def test_exact_names_and_other_engines_are_unchanged():
    rules = sensitive.effective(None)
    assert rules.source_types("email_address") == rules.field_types("email_address") == {"email"}
    assert rules.source_types("name") == {"name"}
    # field_types (log detection, the VRL) keeps exact names only
    assert rules.field_types("newEmail") == frozenset()
    assert "newemail" not in rules.names


def test_saved_custom_rules_match_compound_names_too():
    payload = {"custom_types": [{"id": "custom_member_no", "label": "MEMBER", "category": "personal"}],
               "custom_rules": [{"type_id": "custom_member_no", "mode": "field", "names": ["memberNo"], "enabled": True},
                                {"type_id": "email", "mode": "field", "names": ["mailbox"], "enabled": True}]}
    rules = sensitive.effective(payload)
    assert rules.source_types("memberNo") == {"custom_member_no"}
    assert rules.source_types("member_no") == {"custom_member_no"}
    assert rules.source_types("newMemberNo") == {"custom_member_no"}
    assert rules.source_types("ownerMailbox") == {"email"}
    assert rules.source_types("memberNoVerified") == frozenset()
    # a type turned off is off for compound names as well
    assert sensitive.effective({"enabled_types": ["phone"]}).source_types("newEmail") == frozenset()


def test_mail_before_a_carrier_is_email_not_address():
    rules = sensitive.effective(None)
    for name in ("mailAddress", "mailAddr", "mail_address", "MAIL_ADDR", "userMailAddress", "mailAddressList",
                 "receiverMailAddr"):
        assert rules.source_types(name) == {"email"}, name
    # address and addr still mean an address after any other word
    for name in ("billingAddress", "deliveryAddr", "homeAddress", "shippingAddr", "customerAddress", "residentAddress",
                 "address2"):
        assert rules.source_types(name) == {"address"}, name
    # mail alone is no email: a mail's text, server or subject
    for name in ("mailText", "mailServer", "mailSubject", "mailbox", "userMail", "sendMail", "mailType"):
        assert rules.source_types(name) == frozenset(), name
    # taint sources only: log detection and the VRL keep the type's own field names
    assert rules.field_types("mailAddress") == frozenset()
    assert "mailaddress" not in rules.names


def test_generic_rule_names_count_only_exactly_whoever_saved_them():
    payload = {"custom_types": [{"id": "custom_member", "label": "MEMBER", "category": "personal"}],
               "custom_rules": [{"type_id": "custom_member", "mode": "field", "names": ["id", "no", "key", "code"],
                                 "enabled": True},
                                {"type_id": "email", "mode": "field", "names": ["id", "value"], "enabled": True}]}
    rules = sensitive.effective(payload)
    # the exact field name is what was saved
    assert rules.source_types("id") == {"custom_member", "email"}
    assert rules.source_types("no") == {"custom_member"}
    assert rules.source_types("value") == {"email"}
    # never the end of a longer name, for a saved type or a built-in one
    for name in ("userId", "orderId", "user_id", "ORDER_ID", "orderNo", "primaryKey", "statusCode", "maxValue"):
        assert rules.source_types(name) == frozenset(), name
    # more specific saved names still match as compound names
    specific = sensitive.effective({"custom_types": [{"id": "custom_member", "label": "M", "category": "personal"}],
                                    "custom_rules": [{"type_id": "custom_member", "mode": "field",
                                                      "names": ["member_id", "memberNo"], "enabled": True}]})
    assert specific.source_types("newMemberId") == {"custom_member"}
    assert specific.source_types("ownerMemberNo") == {"custom_member"}
    assert specific.source_types("userId") == frozenset()


# ---- exact rules: names that match only as the whole field name ------------------------------------------------


def test_an_exact_custom_rule_matches_only_the_names_written():
    member = [{"id": "custom_member_no", "label": "MEMBER", "category": "personal"}]
    exact = sensitive.effective({"custom_types": member, "custom_rules": [
        {"type_id": "custom_member_no", "mode": "field", "names": ["gayoung"], "exact": True}]})
    # case, `_` and `-` are still ignored
    for name in ("gayoung", "ga_young", "GaYoung", "GA-YOUNG"):
        assert exact.source_types(name) == {"custom_member_no"}, name
        assert exact.field_types(name) == {"custom_member_no"}, name
    for name in ("userGayoung", "gayoungNo", "newGayoung", "gayoungs"):
        assert exact.source_types(name) == frozenset(), name
    # the same rule without exact (or exact false) still matches compound names
    for flag in ({}, {"exact": False}):
        loose = sensitive.effective({"custom_types": member, "custom_rules": [
            {"type_id": "custom_member_no", "mode": "field", "names": ["gayoung"], **flag}]})
        assert loose.source_types("userGayoung") == loose.source_types("gayoungNo") == {"custom_member_no"}
        assert loose.source_types("gayoung") == {"custom_member_no"}


def test_an_exact_rule_holds_for_its_own_type_and_leaves_builtin_names_alone():
    rules = sensitive.effective({"custom_types": [{"id": "custom_member_no", "label": "M", "category": "personal"}],
                                 "custom_rules": [
        {"type_id": "custom_member_no", "mode": "field", "names": ["gayoung"]},
        {"type_id": "email", "mode": "field", "names": ["gayoung", "email"], "exact": True}]})
    # gayoung is exact for email only: a compound name still means the type that did not mark it exact
    assert rules.source_types("gayoung") == {"custom_member_no", "email"}
    assert rules.source_types("userGayoung") == {"custom_member_no"}
    # email is also a built-in name of the email type: exact for email now, but the type's other built-in names
    # (email_address, user_email) are exact names themselves and mailAddress comes from builtin.json's extra names
    assert rules.source_types("newEmail") == frozenset()
    assert rules.source_types("userEmail") == rules.source_types("emailAddress") == {"email"}
    # a saved exact rule leaves the type's built-in compound names alone, builtin.json's extra names included
    assert rules.source_types("mailAddress") == rules.source_types("userMailAddr") == {"email"}
    # a value rule ignores exact
    value = {"type_id": "email", "mode": "value", "pattern": r"MAIL-\d{4}"}
    assert (sensitive.effective({"custom_rules": [{**value, "exact": True}]}).version
            == sensitive.effective({"custom_rules": [value]}).version)


def test_an_exact_builtin_override_stops_compound_names():
    base = sensitive.effective(None)
    assert base.source_types("userEmail") == base.source_types("newEmail") == {"email"}
    rules = sensitive.effective({"builtin_overrides": {"builtin:email:field": {"names": ["email"], "exact": True}}})
    for name in ("email", "Email", "e_mail", "E-Mail"):
        assert rules.source_types(name) == {"email"}, name
    # Blocking, not dropping: email still claims the words it covers in a compound name and then gives no type, so
    # a neighbouring type (address, after the carrier) does not win emailAddress instead.
    for name in ("userEmail", "newEmail", "ownerEmails", "emailAddress", "emailAddr"):
        assert rules.source_types(name) == frozenset(), name
    # builtin.json's extra email names (mail_address, mail_addr) block too when the built-in rule is exact
    for name in ("mailAddress", "userMailAddr", "mail_address"):
        assert base.source_types(name) == {"email"}, name
        assert rules.source_types(name) == frozenset(), name
    assert rules.source_types("billingAddress") == rules.source_types("deliveryAddr") == {"address"}
    assert rules.source_types("newPassword") == base.source_types("newPassword") == {"password"}
    assert rules.source_types("userPhone") == base.source_types("userPhone") == {"phone"}
    # the same names without exact still match compound names
    loose = sensitive.effective({"builtin_overrides": {"builtin:email:field": {"names": ["email"]}}})
    assert loose.source_types("newEmail") == loose.source_types("userEmail") == {"email"}
    # exact alone (the bundled names kept) is an override too
    kept = sensitive.clean_builtin_overrides({"builtin:email:field": {"names": sensitive.field_names("email"),
                                                                     "exact": True}})
    assert kept == {"builtin:email:field": {"names": sensitive.field_names("email"), "pattern": None,
                                            "enabled": True, "exact": True}}
    assert sensitive.effective({"builtin_overrides": kept}).source_types("newEmail") == frozenset()
    assert sensitive.effective({"builtin_overrides": kept}).source_types("user_email") == {"email"}
    # exact false, or exact on a value rule, saves nothing
    assert sensitive.clean_builtin_overrides({"builtin:email:field": {"names": sensitive.field_names("email"),
                                                                     "exact": False}}) == {}
    value = sensitive.builtin_rule_defaults()["builtin:email:value"]
    assert sensitive.clean_builtin_overrides({"builtin:email:value": {"pattern": value["pattern"], "exact": True}}) == {}
    with pytest.raises(ValueError):
        sensitive.clean_builtin_overrides({"builtin:email:field": {"names": ["email"], "exact": "yes"}})


def test_the_version_changes_only_with_an_exact_rule():
    member = [{"id": "custom_member_no", "label": "M", "category": "personal"}]
    rule = {"type_id": "custom_member_no", "mode": "field", "names": ["gayoung"]}
    plain = sensitive.effective({"custom_types": member, "custom_rules": [rule]})
    assert sensitive.effective({"custom_types": member, "custom_rules": [{**rule, "exact": False}]}).version == plain.version
    exact = sensitive.effective({"custom_types": member, "custom_rules": [{**rule, "exact": True}]})
    assert exact.version != plain.version and exact.types == plain.types
    # the hash of a payload without exact is the one it always had (no new key)
    assert plain.version == sensitive._hash({"schema": sensitive.SCHEMA, "normalize": sensitive.NORMALIZE,
                                             "types": list(plain.types)})
    names = {"names": ["email"]}
    assert (sensitive.effective({"builtin_overrides": {"builtin:email:field": {**names, "exact": False}}}).version
            == sensitive.effective({"builtin_overrides": {"builtin:email:field": names}}).version)
    assert (sensitive.effective({"builtin_overrides": {"builtin:email:field": {**names, "exact": True}}}).version
            != sensitive.effective({"builtin_overrides": {"builtin:email:field": names}}).version)
    # a turned-off exact rule is no rule
    off = sensitive.effective({"custom_types": member, "custom_rules": [{**rule, "exact": True, "enabled": False}]})
    assert off.version == sensitive.effective({"custom_types": member, "custom_rules": []}).version


def test_code_worker_config_accepts_an_exact_builtin_override():
    config, _ = sensitive.code_worker_config({"custom_rules": [], "builtin_overrides": {
        "builtin:email:field": {"names": ["email"], "exact": True}}})
    assert config["rules"][0]["names"] == ["email"] and "exact" not in config["rules"][0]
