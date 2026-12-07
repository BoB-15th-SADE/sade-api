"""fixtures/sensitive/cases.yaml on the code engine: field cases only (declarations have no values).
docs/SENSITIVE_RULES.md. All values are made up."""
import datetime
import pathlib

import pytest
import yaml

from sade_common import sensitive
from sade_code_worker.analysis.sensitive import rules
from sade_code_worker.analysis.sensitive.extraction import Declaration

DOC = yaml.safe_load((pathlib.Path(__file__).parents[3] / "fixtures" / "sensitive" / "cases.yaml").read_text(encoding="utf-8"))
CASES = [c for c in sensitive.expand_cases(DOC) if c.kind == "field"]
BUILTIN = rules.validate_config({})
CUSTOM = rules.validate_config(DOC["custom"]["payload"])  # the Data Types payload, through the adapter


def classify(name, cfg):
    declaration = Declaration({"api": {"service": "s", "method": "POST", "path": "/x"}, "location": "request.body"},
                              {"type": "string"}, [], (name,), ())
    result = rules.classify(declaration, cfg, datetime.date(2026, 11, 9))
    return tuple(sorted(m["type_id"] for m in result["matches"] if not m["excluded"]))


@pytest.mark.parametrize("case", CASES, ids=lambda c: f"{c.group}-{c.name}")
def test_code_engine(case):
    assert classify(case.text, CUSTOM if case.group == "custom" else BUILTIN) == case.expect["code"], case.why


def test_the_type_table_is_the_shared_one():
    from sade_code_worker.analysis.sensitive import types
    assert [r[0] for r in types.TYPE_DEFS] == sensitive.type_ids()
    assert types.FORMAT_TYPES == {"email": "email", "password": "password", "birth-date": "birth_date"}


def test_a_data_types_payload_becomes_a_rule_snapshot():
    assert CUSTOM["rules"][0]["id"] == "rule_1" and CUSTOM["rules"][0]["mode"] == "field"
    assert "passport" not in CUSTOM["enabled_types"]
    assert any(r["mode"] == "value" for r in CUSTOM["rules"])  # kept, never applied to declarations


def test_builtin_edit_replaces_code_scan_names_and_restore_reinstates_them():
    cfg = rules.validate_config({"builtin_overrides": {"builtin:birth_date:field": {"names": ["birth_record"]}}, "custom_rules": []})
    assert classify("birth_record", cfg) == ("birth_date",)
    assert classify("dob", cfg) == ()
    assert classify("dob", rules.validate_config({"builtin_overrides": {}, "custom_rules": []})) == ("birth_date",)
