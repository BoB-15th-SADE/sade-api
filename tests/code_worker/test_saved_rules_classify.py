"""code-worker reads the saved Data Types rules (ops.sensitive_rules) when a classification starts.

Rules save -> sensitive_classify jobs (backend) -> code-worker pins the newest saved rules -> labels on code and
uploaded-spec fields, on a disposable PostgreSQL database (SADE_STAGING_TEST_DATABASE_URL, *_test). Values made up.
"""
import pathlib
from uuid import uuid4

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
import pytest
import yaml

from sade_common import db, jobs, sensitive
from sade_common.migrate import apply_migrations
from sade_common.tables.code_sensitive import digest
from sade_backend.services import policy_engine, recompute
from sade_code_worker.analysis.sensitive import rules as code_rules, saved_rules
from sade_code_worker.analysis.sensitive import worker as classify_worker
from sade_code_worker.analysis.sensitive.extraction import Declaration
from sade_code_worker.analysis.sensitive.pipeline import analyze
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.result_publisher import publish
from sade_code_worker.scan import scan_snapshot
from .test_sensitive_staging_integration import database, MIGRATIONS, TEST_URL  # noqa: F401

pytestmark = pytest.mark.skipif(not TEST_URL, reason="requires dedicated staging test PostgreSQL")

JAVA = ('@RestController class C { @GetMapping("/customers/{id}") Customer get() { return null; } }\n'
        'class Customer { private String custEml; private String email; private String nickname; }')
SPEC = {"openapi": "3.0.3", "info": {"title": "customer", "version": "1"},
        "paths": {"/customers": {"get": {"responses": {"200": {"description": "OK", "content": {"application/json": {
            "schema": {"type": "object", "properties": {"cust_eml": {"type": "string"},
                                                        "email": {"type": "string"}}}}}}}}}}}
CUSTOM = {"enabled_types": policy_engine.TYPE_IDS,
          "custom_rules": [{"type_id": "email", "mode": "field", "names": ["cust_eml"], "pattern": None,
                            "enabled": True}]}
CASES = pathlib.Path(__file__).resolve().parents[2] / "fixtures" / "sensitive" / "cases.yaml"


def bundle():
    artifacts = scan_snapshot(SourceSnapshot("example/sample", "https://github.com/example/sample", "a" * 40, None,
                                             {"src/main/java/x/C.java": JAVA}), str(uuid4()))
    return artifacts, dict(inventory=artifacts["code_inventory.json"], flow=artifacts["code_flow.json"],
                           openapi={k[8:-5]: v for k, v in artifacts.items() if k.startswith("OpenAPI/")})


@pytest.fixture
def inputs(database):
    url, _ = database
    apply_migrations(MIGRATIONS)
    artifacts, code_bundle = bundle()
    payload = {"source_id": str(uuid4()), "repo": "example/sample", "branch": "main"}
    with db.connect(url) as conn:
        job_id = jobs.enqueue(conn, "test-publish", payload, created_by="test")
        code = str(publish(conn, {"id": job_id, "payload": payload}, artifacts))
        spec = str(conn.execute("INSERT INTO staging.openapi_spec(id,source_ref,status,source,service,payload) "
                                "VALUES (gen_random_uuid(),'{}','scanned','upload','customer',%s) RETURNING id",
                                (Jsonb(SPEC),)).fetchone()[0])
        conn.commit()
    return url, code, spec, code_bundle


def save(url, payload):
    """A Data Types save as PUT /rules/sensitive does it: a new version, then one job per input."""
    with psycopg.connect(url, row_factory=dict_row) as conn:
        version, _ = policy_engine.current_rules(conn)
        policy_engine.save_rules(conn, version, payload)
        recompute.request_classify(conn)


def classify(url):
    with db.connect(url, autocommit=True) as conn:
        while classify_worker.process_one(conn, rules={}) is not None:
            pass


def latest(url, target_type, target_id):
    """(job payload, report) of the target's latest classification."""
    with db.connect(url) as conn:
        job = conn.execute("SELECT status, payload FROM ops.jobs WHERE kind='sensitive_classify' AND "
                           "payload->>'target_id'=%s ORDER BY created_at DESC, id DESC LIMIT 1", (target_id,)).fetchone()
        assert job[0] == "done"
        report = conn.execute("SELECT analysis->'report' FROM staging.sensitive_result WHERE target_type=%s AND "
                              "parent_id=%s AND rule_version=%s", (target_type, target_id,
                                                                   job[1]["rules_version"])).fetchone()[0]
    return job[1], report


def labels(report):
    """Field name -> active labels."""
    out = {}
    for field in report["fields"]:
        name = next((p["property"] for p in reversed(field["target"].get("path") or []) if "property" in p), None)
        if name:
            out[name] = sorted(m["type_id"] for m in field["matches"] if not m["excluded"])
    return out


def applied(url):
    with psycopg.connect(url, row_factory=dict_row) as conn:
        _, payload = policy_engine.current_rules(conn)
        return recompute.code_scan_applied(conn, sensitive.effective(payload).version)


def test_saved_field_rule_labels_code_and_spec_until_removed(inputs):
    url, code, spec, _ = inputs
    save(url, CUSTOM)
    assert applied(url)["state"] == "pending"
    classify(url)
    job, code_report = latest(url, "code_inventory", code)
    _, spec_report = latest(url, "openapi_spec", spec)
    record = {"version": 2, "current": sensitive.effective(CUSTOM).version}
    assert job["saved_rules"] == record and code_report["saved_rules"] == record
    assert labels(code_report)["custEml"] == ["email"] and labels(spec_report)["cust_eml"] == ["email"]
    assert applied(url) == {"engine": "code_scan", "state": "synced", "version": record["current"]}

    save(url, policy_engine.DEFAULT_RULES)  # the rule removed
    classify(url)
    job, code_report = latest(url, "code_inventory", code)
    _, spec_report = latest(url, "openapi_spec", spec)
    assert job["saved_rules"]["version"] == 3
    assert labels(code_report)["custEml"] == [] and labels(spec_report)["cust_eml"] == []
    assert labels(code_report)["email"] == ["email"]
    assert applied(url)["state"] == "synced"


def test_default_saved_rules_classify_like_the_built_in_rules(inputs):
    """Migration version 1 (every type on, no custom rule) gives the dev-v2 result: same snapshot, same fields."""
    url, code, _, code_bundle = inputs
    with psycopg.connect(url, row_factory=dict_row) as conn:
        recompute.request_classify(conn)
    classify(url)
    job, report = latest(url, "code_inventory", code)
    expected, snapshot = analyze(code_bundle, {}, job["analysis_at"])
    assert job["saved_rules"]["version"] == 1
    assert job["rules_version"] == digest(snapshot) == digest(code_rules.validate_config({}))
    assert report["fields"] == expected["fields"]
    # Same input and same rules: classifying again changes nothing.
    with psycopg.connect(url, row_factory=dict_row) as conn:
        recompute.request_classify(conn)
    classify(url)
    again, report_again = latest(url, "code_inventory", code)
    assert again["rules_version"] == job["rules_version"] and report_again["fields"] == report["fields"]


@pytest.mark.parametrize("break_rules, error", [
    ("DELETE FROM ops.sensitive_rules", "LookupError"),
    ("ALTER TABLE ops.sensitive_rules RENAME TO sensitive_rules_gone", "UndefinedTable"),
])
def test_unreadable_saved_rules_fall_back_to_the_given_rules(inputs, break_rules, error):
    url, code, _, code_bundle = inputs
    with psycopg.connect(url, row_factory=dict_row) as conn:
        recompute.request_classify(conn)
        conn.execute(break_rules)
    classify(url)
    job, report = latest(url, "code_inventory", code)
    assert job["saved_rules"] == {"version": None, "current": None, "error": error}
    assert report["fields"] == analyze(code_bundle, {}, job["analysis_at"])[0]["fields"]
    assert job["rules_version"] == digest(code_rules.validate_config({}))


def test_cases_table_custom_fields_through_the_saved_rules(database):
    """fixtures/sensitive/cases.yaml custom field cases, with the payload read from ops.sensitive_rules."""
    url, _ = database
    apply_migrations(MIGRATIONS)
    doc = yaml.safe_load(CASES.read_text(encoding="utf-8"))
    with db.connect(url) as conn:
        conn.execute("INSERT INTO ops.sensitive_rules (version, payload) VALUES (2, %s)", (Jsonb(doc["custom"]["payload"]),))
        payload, record = saved_rules.read(conn)
    assert record == {"version": 2, "current": sensitive.effective(doc["custom"]["payload"]).version}
    cfg = code_rules.validate_config(payload)
    for case in sensitive.expand_cases(doc):
        if case.group != "custom" or case.kind != "field":
            continue
        declaration = Declaration({"api": {"service": "s", "method": "POST", "path": "/x"}, "location": "request.body"},
                                  {"type": "string"}, [], (case.text,), ())
        result = code_rules.classify(declaration, cfg, __import__("datetime").date(2026, 11, 10))
        assert tuple(sorted(m["type_id"] for m in result["matches"] if not m["excluded"])) == case.expect["code"], case.name
