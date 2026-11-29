"""Saved settings and Data Types rules queue the jobs that recompute results (backend services/recompute.py).

Backend save -> ops.jobs -> code-worker classification -> analysis-worker mapping -> a new run, on a disposable
PostgreSQL database (SADE_STAGING_TEST_DATABASE_URL, *_test).
"""
import psycopg
from fastapi import Response
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
import pytest

from sade_common import db
from sade_common.migrate import apply_migrations
from sade_analysis_worker.mapping import worker as mapping_worker
from sade_backend.api.results import _status
from sade_backend.services import policy_engine, recompute
from sade_backend.services import settings as settings_service
from sade_code_worker.analysis.sensitive import worker as classify_worker
from .test_sensitive_staging_integration import database, staged, MIGRATIONS, TEST_URL  # noqa: F401

pytestmark = pytest.mark.skipif(not TEST_URL, reason="requires dedicated staging test PostgreSQL")

SPEC = {"openapi": "3.0.3", "info": {"title": "customer", "version": "1"},
        "paths": {"/customers": {"get": {"responses": {"200": {"description": "OK", "content": {"application/json": {
            "schema": {"type": "object", "properties": {"cust_eml": {"type": "string"}}}}}}}}}}}


def prepared(database):
    url, _ = database
    apply_migrations(MIGRATIONS)
    with db.connect(url) as conn:
        parent, _ = staged(conn)
        conn.execute("INSERT INTO staging.openapi_spec(id,source_ref,status,source,service,payload) "
                     "VALUES (gen_random_uuid(),'{}','scanned','upload','customer',%s) RETURNING id", (Jsonb(SPEC),))
        spec = str(conn.execute("SELECT id FROM staging.openapi_spec WHERE source='upload'").fetchone()[0])
        conn.commit()
    # A first run over both inputs, as the scan and the upload leave it.
    with api(url) as conn:
        recompute.request_classify(conn)
    drain(url)
    return url, str(parent), spec


def drain(url, rules=None):
    """Run every queued classification, then every queued mapping. Returns the mapping results."""
    done = []
    with db.connect(url, autocommit=True) as conn:
        while classify_worker.process_one(conn, rules=rules or {}) is not None:
            pass
        while (result := mapping_worker.process_one(conn)) is not None:
            done.append(result)
    return done


def api(url):
    return psycopg.connect(url, row_factory=dict_row)


def stale(url):
    with psycopg.connect(url, autocommit=True, row_factory=dict_row) as conn:
        return _status(conn, Response(), None).results_stale


def queued(url, kind):
    with db.connect(url) as conn:
        return conn.execute("SELECT count(*) FROM ops.jobs WHERE kind=%s AND status='queued'", (kind,)).fetchone()[0]


def test_settings_save_queues_one_mapping_that_makes_a_new_run(database):
    url, _, _ = prepared(database)
    assert not stale(url)
    with api(url) as conn:
        base = settings_service.current_version(conn)
        first = settings_service.update(conn, base, {"internal_networks": ["10.0.0.0/8"]})
        conn.commit()
        second = settings_service.update(conn, base + 1, {"partner_ips": [{"name": "acme", "cidr": "203.0.113.0/24"}]})
        conn.commit()
        unchanged = settings_service.update(conn, base + 2, {})
    assert first["job_id"] and second["job_id"] == first["job_id"]  # coalesced while queued
    assert unchanged["job_id"] is None
    assert queued(url, "mapping") == 1
    assert stale(url)
    (result,) = drain(url)
    assert result["status"] == "done"
    with db.connect(url) as conn:
        run = conn.execute("SELECT settings_version FROM result.run WHERE run_id=%s", (result["run_id"],)).fetchone()
    assert run[0] == str(base + 2)
    assert not stale(url)


def test_rules_save_queues_one_classification_per_input(database):
    url, code, spec = prepared(database)
    assert not stale(url)
    with api(url) as conn:
        version, _ = policy_engine.current_rules(conn)
        policy_engine.save_rules(conn, version, policy_engine.DEFAULT_RULES)
        jobs = recompute.request_classify(conn)
        conn.commit()
        again = recompute.request_classify(conn)  # a second save before the worker starts
        conn.commit()
        pending = recompute.code_scan_applied(conn, "sha256:any")
    assert sorted((j["target_type"], j["target_id"]) for j in jobs) == [("code_inventory", code), ("openapi_spec", spec)]
    assert [j["job_id"] for j in again] == [j["job_id"] for j in jobs]
    assert queued(url, "sensitive_classify") == 2
    assert pending["state"] == "pending"
    assert stale(url)
    results = drain(url)
    assert results and results[-1]["status"] == "done"
    assert not stale(url)


def test_applied_without_inputs_is_not_written(database):
    url, _ = database
    apply_migrations(MIGRATIONS)
    with api(url) as conn:
        assert recompute.request_classify(conn) == []
        assert recompute.code_scan_applied(conn, "sha256:any") == {"engine": "code_scan", "state": "not_written",
                                                                    "version": None}
