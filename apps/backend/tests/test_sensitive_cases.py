"""fixtures/sensitive/cases.yaml on the log_upload engine (log_detection.detect), and the stream engine's vector test
is generated from the same file (docs/SENSITIVE_RULES.md). All values are made up."""
import importlib.util
import pathlib

import pytest

from sade_backend.services import log_detection

_spec = importlib.util.spec_from_file_location("sensitive_cases_vector", pathlib.Path(__file__).with_name("sensitive_cases_vector.py"))
cases_vector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cases_vector)

DOC, CASES = cases_vector.load()
CUSTOM = log_detection.user_rules(DOC["custom"]["payload"])
VECTOR_TEST = pathlib.Path(__file__).parents[3] / "deploy" / "vector-tests" / "sensitive_cases_test.yaml"


@pytest.mark.parametrize("case", CASES, ids=lambda c: f"{c.group}-{c.kind}-{c.name}")
def test_log_upload_engine(case):
    rules = CUSTOM if case.group == "custom" else None
    got = tuple(sorted(log_detection.detect(cases_vector.sensitive.case_body(case), rules)))
    assert got == case.expect["log_upload"], case.why


def test_a_csv_row_gets_the_same_labels():
    """detect_row (what vector_client sends) reads the body columns with the saved rules the columns carry."""
    columns = log_detection.body_columns({f: {"kind": "column", "column": c} for f, c in
                                          zip(log_detection.BODY_FIELDS, ("req", "res"))}, CUSTOM)
    assert log_detection.detect_row({"req": '{"internalCode": "x"}', "res": "ACC1234"}, columns) == ["account_number", "secret"]


def test_the_vector_test_is_generated_from_the_cases():
    """Regenerate: uv run python apps/backend/tests/sensitive_cases_vector.py > deploy/vector-tests/sensitive_cases_test.yaml"""
    assert VECTOR_TEST.read_text(encoding="utf-8").replace("\r\n", "\n") == cases_vector.test_yaml()


def test_the_stream_transform_names_the_rules_it_applies():
    from sade_backend.services import log_mapping
    text = log_mapping.stream_transform_yaml({}, "kafka", rules=CUSTOM)
    assert log_detection.applied_version(text) == CUSTOM.version != log_detection.BUILTIN.version
    assert log_detection.applied_version(log_mapping.stream_transform_yaml({}, "syslog")) == log_detection.BUILTIN.version


def test_builtin_edits_reach_csv_and_both_stream_transforms():
    from sade_backend.services import log_mapping
    rules = log_detection.user_rules({"builtin_overrides": {
        "builtin:birth_date:field": {"names": ["birth_record"]},
        "builtin:email:value": {"pattern": r"MAIL-\d{4}"},
    }})
    assert "birth_date" not in log_detection.detect('{"dob":"x"}', rules)
    assert log_detection.detect('{"birth_record":"x"}', rules) == {"birth_date"}
    assert log_detection.detect("message MAIL-1234 received", rules) == {"email"}
    for source in ("syslog", "kafka"):
        text = log_mapping.stream_transform_yaml({}, source, rules=rules)
        assert log_detection.applied_version(text) == rules.version
        assert '"birthrecord": ["birth_date"]' in text
        assert '"dob":' not in text
        assert r"MAIL-\d{4}" in text


@pytest.mark.parametrize("pattern", ["O'Brien", r"it\'s", r"^\d{4}$", r"a\$b"])
def test_a_saved_pattern_is_written_as_one_vrl_literal(pattern):
    """' would end VRL's r'…' literal; $ would be read by vector as an environment variable."""
    literal = log_detection.vrl_regex(pattern)
    inner = literal[2:-1]
    assert literal.startswith("r'") and literal.endswith("'") and "'" not in inner
    assert inner.replace("$$", "").count("$") == 0
