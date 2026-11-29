"""sade_common.sensitive: the one set of sensitive data rules (docs/SENSITIVE_RULES.md). All values are made up."""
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
