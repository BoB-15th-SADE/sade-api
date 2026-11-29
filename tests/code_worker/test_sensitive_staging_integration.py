"""Disposable PostgreSQL only: set SADE_STAGING_TEST_DATABASE_URL (*_test).

Each test creates its own database; existing schemas and databases are untouched.
"""
import copy
import os
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.pq import TransactionStatus
from psycopg.types.json import Jsonb
import pytest

from sade_common import db, jobs
from sade_common.migrate import apply_migrations
from sade_common.tables.code_sensitive import digest, read_analysis, read_bundle, save_result
from sade_code_worker.result_publisher import publish
from sade_code_worker.analysis.sensitive.pipeline import analyze, analyze_staged, after_code_scan
from sade_code_worker.analysis.sensitive.extraction import extract
from .test_sensitive_boundaries import sample_bundle

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "db/postgres/migrations"
CORRECTION = "202611082000_align_staging_scan_targets.sql"
TEST_URL = os.environ.get("SADE_STAGING_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not TEST_URL, reason="requires dedicated staging test PostgreSQL")


@pytest.fixture
def database(monkeypatch, tmp_path):
    options = conninfo_to_dict(TEST_URL)
    if not options.get("dbname", "").endswith("_test"):
        pytest.fail("staging integration requires a database name ending in _test")
    name = "staging_" + uuid4().hex + "_test"
    with psycopg.connect(TEST_URL, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_conninfo(TEST_URL, dbname=name)
    monkeypatch.setenv("SADE_DATABASE_URL", url)
    old = tmp_path / "old"
    old.mkdir()
    for path in MIGRATIONS.glob("*.sql"):
        if path.name < CORRECTION:
            (old / path.name).write_bytes(path.read_bytes())
    try:
        yield url, old
    finally:
        # Only the exact database created above can be dropped.
        with psycopg.connect(TEST_URL, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


def staged(conn, scan_id=None):
    bundle = sample_bundle(scan_id or str(uuid4()))
    job_id = jobs.enqueue(conn, "test-publish", {
        "source_id": str(uuid4()), "repo": "example/sample", "branch": "main"}, created_by="test")
    job = {"id": job_id, "payload": {"source_id": str(uuid4()), "repo": "example/sample", "branch": "main"}}
    artifacts = {"code_inventory.json": bundle["inventory"], "code_flow.json": bundle["flow"],
                 **{"OpenAPI/" + k + ".json": v for k, v in bundle["openapi"].items()}}
    parent = publish(conn, job, artifacts)
    return parent, bundle


def originals(conn):
    # Compare the intentional integer->text cast by value, all other columns exact.
    return {name: conn.execute(sql.SQL("SELECT to_jsonb(t) - 'rule_version' || "
                    "jsonb_build_object('rule_version', rule_version::text) FROM staging.{} t ORDER BY id")
                    .format(sql.Identifier(name))).fetchall()
            for name in ("code_inventory", "code_flow", "openapi_spec")}


@pytest.mark.parametrize("alternate", [False, True])
def test_upgrade_preserves_legacy_rows_and_migration_ledger(database, alternate):
    url, old = database
    if alternate:
        # Reproduce the second historic schema being installed first.
        with db.connect(url) as conn:
            conn.execute("CREATE SCHEMA staging")
            conn.execute((MIGRATIONS / "202611081800_code_sensitive_staging.sql").read_text(encoding="utf-8"))
    apply_migrations(old)
    with db.connect(url) as conn:
        # Seed the two historically possible parent schemes without changing IDs.
        if alternate:
            conn.execute("ALTER TABLE staging.code_flow ALTER COLUMN parent_id DROP NOT NULL")
            conn.execute("ALTER TABLE staging.openapi_spec DROP CONSTRAINT openapi_spec_check")
        parent, bundle = staged(conn)
        conn.execute("UPDATE staging.code_inventory SET rule_version=17")
        if alternate:
            conn.execute("UPDATE staging.code_flow SET parent_id=%s", (parent,))
            conn.execute("UPDATE staging.openapi_spec SET parent_id=%s", (parent,))
            conn.execute("ALTER TABLE staging.code_flow ALTER COLUMN parent_id SET NOT NULL")
            conn.execute("ALTER TABLE staging.openapi_spec ADD CONSTRAINT openapi_spec_check CHECK "
                         "((source='generated' AND parent_id IS NOT NULL AND scan_id IS NOT NULL AND scan_status IS NOT NULL)"
                         " OR (source='upload' AND parent_id IS NULL))")
        upload = conn.execute("INSERT INTO staging.openapi_spec(source_ref,status,source,service,payload) "
            "VALUES ('{}','scanned','upload','upload','{}') RETURNING id").fetchone()[0]
        for target in (parent, upload):
            conn.execute("INSERT INTO staging.sensitive_result(source_ref,rule_version,parent_id,status,payload,analysis) "
                "VALUES ('{}','legacy',%s,'done','[]','{}')", (target,))
        before = originals(conn)
        results = conn.execute("SELECT id,parent_id,payload,analysis,created_at FROM staging.sensitive_result ORDER BY id").fetchall()
        ledger = conn.execute("SELECT * FROM public.schema_migrations ORDER BY filename").fetchall()
    remaining = sorted(p.name for p in MIGRATIONS.glob('*.sql') if p.name >= CORRECTION)
    assert apply_migrations(MIGRATIONS) == remaining
    assert apply_migrations(MIGRATIONS) == []
    with db.connect(url) as conn:
        after = originals(conn)
        for name, old_rows in before.items():
            assert len(after[name]) == len(old_rows)
            for (old,), (current,) in zip(old_rows, after[name]):
                assert {key: current[key] for key in old} == old
                # Upload metadata added after the correction remains NULL on historic rows.
                assert all(value is None for key, value in current.items() if key not in old)
        assert conn.execute("SELECT id,parent_id,payload,analysis,created_at FROM staging.sensitive_result ORDER BY id").fetchall() == results
        assert conn.execute("SELECT * FROM public.schema_migrations WHERE filename<%s ORDER BY filename", (CORRECTION,)).fetchall() == ledger
        assert {r[0] for r in conn.execute("SELECT target_type FROM staging.sensitive_result")} == {"code_inventory", "openapi_spec"}
        assert {r[0] for r in conn.execute("SELECT data_type FROM information_schema.columns WHERE table_schema='staging' "
            "AND table_name IN ('code_inventory','code_flow','openapi_spec','sensitive_result') AND column_name='rule_version'")} == {"text"}
        assert read_bundle(conn, parent) == bundle
        assert conn.execute("SELECT rule_version FROM staging.code_inventory WHERE id=%s", (parent,)).fetchone()[0] == "17"
        # The unchanged CodeScan publisher must work on either upgraded schema.
        new_parent, new_bundle = staged(conn)
        assert read_bundle(conn, new_parent) == new_bundle


@pytest.mark.parametrize("problem", ["duplicate-scan", "missing-target", "ambiguous-target", "missing-service"])
def test_bad_legacy_data_aborts_upgrade_atomically(database, problem):
    url, old = database
    apply_migrations(old)
    with db.connect(url) as conn:
        parent, _ = staged(conn)
        if problem == "duplicate-scan":
            job = jobs.enqueue(conn, "test-publish", {}, created_by="test")
            conn.execute("INSERT INTO staging.code_inventory(job_id,source_ref,status,scan_id,commit,scan_status,payload) "
                "SELECT %s,source_ref,status,scan_id,commit,scan_status,payload FROM staging.code_inventory", (job,))
        elif problem in ("missing-target", "ambiguous-target"):
            target = str(uuid4()) if problem == "missing-target" else parent
            if problem == "ambiguous-target":
                conn.execute("INSERT INTO staging.openapi_spec(id,source_ref,status,source,payload) "
                    "VALUES (%s,'{}','scanned','upload','{}')", (target,))
            conn.execute("INSERT INTO staging.sensitive_result(source_ref,rule_version,parent_id,status,payload,analysis) "
                         "VALUES ('{}','legacy',%s,'done','[]','{}')", (target,))
        else:
            conn.execute("UPDATE staging.openapi_spec SET service=NULL")
        before = originals(conn)
    with pytest.raises(psycopg.Error):
        apply_migrations(MIGRATIONS)
    with db.connect(url) as conn:
        assert originals(conn) == before
        assert conn.execute("SELECT count(*) FROM public.schema_migrations WHERE filename=%s", (CORRECTION,)).fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM information_schema.columns WHERE table_schema='staging' "
            "AND table_name='sensitive_result' AND column_name='target_type'").fetchone()[0] == 0


def test_scan_bundle_classification_and_retry_never_rewrite_originals(database):
    url, _ = database
    apply_migrations(MIGRATIONS)
    with db.connect(url) as conn:
        parent, bundle = staged(conn, "selected-scan")
        newer, newer_bundle = staged(conn, "newer-scan")
        # Query by the selected scan, even when a newer Flow/spec exists.
        assert read_bundle(conn, parent) == bundle
        assert read_bundle(conn, newer) == newer_bundle
        before = originals(conn)
    first = analyze_staged(parent, rules={}, analysis_at="2026-11-08T00:00:00Z", database_url=url)
    again = after_code_scan(**bundle, inventory_id=parent, rules={}, analysis_at="2026-11-08T01:00:00Z", database_url=url)
    assert again["sensitive_result_id"] == first["sensitive_result_id"]
    with db.connect(url) as conn:
        assert originals(conn) == before
        result = read_analysis(conn, first["sensitive_result_id"])
        assert result["bundle"] == bundle and result["target_type"] == "code_inventory"
        assert result["analysis_at"] == "2026-11-08T01:00:00+00:00"
    different = copy.deepcopy(bundle)
    different["inventory"]["scan"]["issues"].append({"code": "TEST", "at": "", "detail": "changed"})
    with pytest.raises(ValueError, match="differ"):
        after_code_scan(**different, inventory_id=parent, rules={}, analysis_at="2026-11-08T00:00:00Z", database_url=url)


def test_missing_or_mixed_scan_artifacts_do_not_fall_back(database):
    url, _ = database
    apply_migrations(MIGRATIONS)
    with db.connect(url) as conn:
        parent, bundle = staged(conn)
        staged(conn)
        conn.execute("UPDATE staging.code_flow SET commit=%s WHERE scan_id=%s", ("b" * 40, bundle["inventory"]["scan"]["id"]))
        with pytest.raises(ValueError, match="metadata"):
            read_bundle(conn, parent)
        conn.execute("DELETE FROM staging.code_flow WHERE scan_id=%s", (bundle["inventory"]["scan"]["id"],))
        with pytest.raises(ValueError, match="missing code_flow"):
            read_bundle(conn, parent)
        # A selected scan's missing spec cannot be filled by a newer scan.
        other, other_bundle = staged(conn)
        conn.execute("DELETE FROM staging.openapi_spec WHERE scan_id=%s", (other_bundle["inventory"]["scan"]["id"],))
        with pytest.raises(ValueError, match="missing generated OpenAPI"):
            read_bundle(conn, other)


def test_typed_upload_target_and_transaction_ownership(database):
    url, _ = database
    apply_migrations(MIGRATIONS)
    with db.connect(url) as conn:
        parent, bundle = staged(conn)
        # Deliberate UUID collision across tables proves that target type matters.
        conn.execute("INSERT INTO staging.openapi_spec(id,source_ref,status,source,service,payload) "
            "VALUES (%s,'{}','scanned','upload','uploaded',%s)", (parent, Jsonb({"openapi": "3.1.0"})))
        report, cfg = analyze(bundle, {}, "2026-11-08T00:00:00Z")
        code_id = save_result(conn, parent, report, cfg, [])
        upload_id = save_result(conn, parent, report, cfg, [], target_type="openapi_spec")
        assert code_id != upload_id
        assert read_analysis(conn, upload_id)["openapi"] == {"openapi": "3.1.0"}
        assert conn.execute("SELECT scan_id FROM staging.openapi_spec WHERE id=%s", (parent,)).fetchone()[0] is None
        with db.connect(url) as observer:
            assert observer.execute("SELECT count(*) FROM staging.sensitive_result").fetchone()[0] == 0
        with pytest.raises(ValueError, match="snapshot"):
            save_result(conn, parent, report, {"different": True}, [])
        new_rules = {"different": True}
        revised = {**report, "rules_version": digest(new_rules)}
        assert save_result(conn, parent, revised, new_rules, []) != code_id
        generated = conn.execute("SELECT id FROM staging.openapi_spec WHERE source='generated'").fetchone()[0]
        with pytest.raises(KeyError):
            save_result(conn, generated, report, cfg, [], target_type="openapi_spec")
    with db.connect(url) as conn:
        assert conn.execute("SELECT count(*) FROM staging.sensitive_result").fetchone()[0] == 3


def test_failed_target_cannot_store_successful_judgment(database):
    url, _ = database
    apply_migrations(MIGRATIONS)
    with db.connect(url) as conn:
        parent, _ = staged(conn)
        conn.execute("UPDATE staging.code_inventory SET scan_status='failed' WHERE id=%s", (parent,))
        report = {"rules_version": digest({}), "status": "completed"}
        with pytest.raises(ValueError, match="failed scan"):
            save_result(conn, parent, report, {}, [])
        save_result(conn, parent, {**report, "status": "failed"}, {}, [])
        assert conn.execute("SELECT status FROM staging.sensitive_result").fetchone()[0] == "failed"


def test_job_finish_callback_is_atomic_and_stale_lease_cannot_write(database):
    url, _ = database
    apply_migrations(MIGRATIONS)
    with db.connect(url, autocommit=True) as conn:
        parent, bundle = staged(conn)
        report, cfg = analyze(bundle, {}, "2026-11-08T00:00:00Z")
        kind = "test-classify-" + str(uuid4())
        job_id = jobs.enqueue(conn, kind, {}, created_by="test")
        job = jobs.claim(conn, [kind], "test")
        def callback(tx):
            save_result(tx, parent, report, cfg, [], job_id=job_id)
        assert not jobs.finish(conn, job_id, str(uuid4()), status="done", write_result=callback)
        def broken(tx):
            callback(tx)
            raise RuntimeError("after-save failure")
        with pytest.raises(RuntimeError, match="after-save"):
            jobs.finish(conn, job_id, str(job["lease_token"]), status="done", write_result=broken)
        assert conn.execute("SELECT count(*) FROM staging.sensitive_result").fetchone()[0] == 0
        assert conn.execute("SELECT status FROM ops.jobs WHERE id=%s", (job_id,)).fetchone()[0] == "running"
        assert jobs.finish(conn, job_id, str(job["lease_token"]), status="done", write_result=callback)
        with db.connect(url) as observer:
            assert observer.execute("SELECT count(*) FROM staging.sensitive_result").fetchone()[0] == 1
            assert observer.execute("SELECT status FROM ops.jobs WHERE id=%s", (job_id,)).fetchone()[0] == "done"


def test_health_check_returns_idle_connection_and_claim_is_visible(database):
    url, _ = database
    apply_migrations(MIGRATIONS)
    with db.connect(url) as conn:
        assert conn.info.transaction_status == TransactionStatus.IDLE
        with conn.transaction():
            kind = "test-claim-" + str(uuid4())
            job_id = jobs.enqueue(conn, kind, {}, created_by="test")
        claimed = jobs.claim(conn, [kind], "test")
        assert str(claimed["id"]) == job_id
        with db.connect(url) as observer:
            assert observer.execute("SELECT status FROM ops.jobs WHERE id=%s", (job_id,)).fetchone()[0] == "running"


def test_result_transaction_locks_the_selected_original(database):
    url, _ = database
    apply_migrations(MIGRATIONS)
    with db.connect(url) as conn:
        parent, _ = staged(conn)
    with db.connect(url) as reader:
        read_bundle(reader, parent, lock=True)
        with db.connect(url) as publisher:
            publisher.execute("SET LOCAL lock_timeout='100ms'")
            with pytest.raises(psycopg.errors.LockNotAvailable):
                publisher.execute("UPDATE staging.code_inventory SET created_at=now() WHERE id=%s", (parent,))
            publisher.rollback()
        reader.commit()
    with db.connect(url) as publisher:
        publisher.execute("UPDATE staging.code_inventory SET created_at=now() WHERE id=%s", (parent,))


def test_scheduled_file_and_jsonb_inputs_inspect_the_same_fields(database):
    url, _ = database
    apply_migrations(MIGRATIONS)
    with db.connect(url) as conn:
        parent, bundle = staged(conn)
        bundle["inventory"]["apis"][0]["fields"]["request"]["body"] = {"content": [{
            "media_type": "application/json", "schema": {"type": "object", "properties": {
                "longProperty": {"type": "string"}, "x": {"type": "string"}, "email": {"type": "string"}}}}]}
        conn.execute("UPDATE staging.code_inventory SET payload=%s WHERE id=%s", (Jsonb(bundle["inventory"]), parent))
        assert extract(bundle, quantum=2) == extract(read_bundle(conn, parent), quantum=2)
