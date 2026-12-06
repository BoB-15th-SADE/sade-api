"""Analyzer -> real PostgreSQL -> mapper regressions; disposable databases only."""
import copy
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from uuid import UUID, uuid4

from psycopg.types.json import Jsonb
import psycopg
from psycopg.rows import dict_row
import pytest

from sade_common import db, jobs
from sade_common.migrate import apply_migrations
from sade_common.tables.code_sensitive import begin_analysis, digest, save_result
from sade_code_worker.analysis.sensitive.pipeline import analyze, analyze_staged
from sade_code_worker.analysis.sensitive.worker import process_one
from sade_analysis_worker.mapping.staging import map_staged, mapping_stale, read_staged
from sade_analysis_worker.mapping.model import MappingRetryableError
from .test_sensitive_staging_integration import database, staged, MIGRATIONS, TEST_URL, originals

pytestmark = pytest.mark.skipif(not TEST_URL, reason="requires dedicated staging test PostgreSQL")


def prepared(database):
    url, _ = database
    apply_migrations(MIGRATIONS)
    with db.connect(url) as conn:
        parent, bundle = staged(conn)
    report, rules = analyze(bundle, {}, "2026-11-08T00:00:00Z")
    return url, parent, bundle, report, rules


def test_request_order_failure_and_same_execution(database):
    url, parent, bundle, report, rules = prepared(database)
    with db.connect(url, autocommit=True) as conn:
        old = begin_analysis(conn)
        new = begin_analysis(conn)
        with conn.transaction():
            identifier = save_result(conn, parent, report, rules, [], execution=new)
        before = conn.execute("SELECT * FROM staging.sensitive_result").fetchall()
        with conn.transaction():
            assert save_result(conn, parent, {**report, "analysis_at": "2099-01-01T00:00:00Z"},
                               rules, [], execution=old) == identifier
        assert conn.execute("SELECT * FROM staging.sensitive_result").fetchall() == before
        with conn.transaction():
            save_result(conn, parent, report, rules, [], execution={**new, "id": str(uuid4())})
        assert conn.execute("SELECT * FROM staging.sensitive_result").fetchall() == before
        with conn.transaction():
            assert save_result(conn, parent, report, rules, [], execution=new) == identifier
        with pytest.raises(ValueError, match="same execution"):
            with conn.transaction():
                save_result(conn, parent, report, rules, [{"different": True}], execution=new)
        with conn.transaction():
            save_result(conn, parent, {**report, "status": "failed"}, rules, [], execution=begin_analysis(conn))
        assert conn.execute("SELECT * FROM staging.sensitive_result").fetchall() == before


def test_two_valid_jobs_late_old_finish_and_lease(database):
    url, parent, bundle, report, rules = prepared(database)
    kind = "test-order-" + str(uuid4())
    with db.connect(url, autocommit=True) as conn:
        old = jobs.enqueue(conn, kind, {}, created_by="test")
        new = jobs.enqueue(conn, kind, {}, created_by="test")
        a, b = jobs.claim(conn, [kind], "a"), jobs.claim(conn, [kind], "b")
        assert str(a["id"]) == old and str(b["id"]) == new
        def finish(job, marker):
            return jobs.finish(conn, str(job["id"]), str(job["lease_token"]), status="done",
                write_result=lambda tx: save_result(tx, parent, {**report, "analysis_at": marker}, rules, [], job_id=job["id"]))
        assert finish(b, "2026-11-08T00:00:00Z")
        before = conn.execute("SELECT * FROM staging.sensitive_result").fetchall()
        assert finish(a, "2099-01-01T00:00:00Z")
        assert conn.execute("SELECT * FROM staging.sensitive_result").fetchall() == before
        assert not finish(a, "2099-01-01T00:00:00Z")


def test_concurrent_first_inserts_keep_newer_request(database):
    url, parent, bundle, report, rules = prepared(database)
    with db.connect(url) as conn:
        old, new = begin_analysis(conn), begin_analysis(conn)
    written, release = Event(), Event()
    def writer(execution, hold=False):
        with db.connect(url) as conn:
            identifier = save_result(conn, parent, {**report, "marker": execution["id"]}, rules, [], execution=execution)
            if hold:
                written.set()
                assert release.wait(10)
            return identifier
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(writer, new, True)
        assert written.wait(10)
        second = pool.submit(writer, old)
        release.set()
        assert first.result(10) == second.result(10)
    with db.connect(url) as conn:
        assert conn.execute("SELECT analysis->'execution'->>'id' FROM staging.sensitive_result").fetchone()[0] == new["id"]


def test_legacy_judgment_is_not_silently_replaced(database):
    url, parent, bundle, report, rules = prepared(database)
    with db.connect(url) as conn:
        save_result(conn, parent, report, rules, [])
    with db.connect(url) as conn:
        before = conn.execute("SELECT * FROM staging.sensitive_result").fetchall()
        with pytest.raises(ValueError, match="comparable execution"):
            save_result(conn, parent, report, rules, [], execution=begin_analysis(conn))
        assert conn.execute("SELECT * FROM staging.sensitive_result").fetchall() == before


def test_mapper_reads_same_scan_and_tracks_reanalysis(database):
    url, parent, bundle, report, rules = prepared(database)
    with db.connect(url) as conn:
        staged(conn)  # A newer scan must not leak into the selected bundle.
        before = originals(conn)
    saved = analyze_staged(parent, rules={}, analysis_at="2026-11-08T00:00:00Z", database_url=url)
    with db.connect(url, autocommit=True) as conn:
        loaded = read_staged(conn, parent, digest(rules), run_id="inspection")
        assert loaded.inputs.code_inventory == bundle["inventory"]
        assert loaded.inputs.code_analysis["status"] in {"completed", "partial"}
        run, latest = map_staged(conn, parent, digest(rules))
        assert latest and not mapping_stale(conn, run)
        row = conn.execute("SELECT inputs,rule_version FROM result.run WHERE run_id=%s", (run,)).fetchone()
        assert row[0]["code"]["judgment"]["id"] == saved["sensitive_result_id"]
        assert row[1] == digest(rules)
        from sade_backend.services.results import Run, judgments_stale
        from datetime import datetime, timezone
        backend_run = Run(run, datetime.now(timezone.utc), row[0])
        assert not judgments_stale(conn, backend_run)
        payload = conn.execute("SELECT payload FROM result.inventory WHERE run_id=%s", (run,)).fetchone()[0]
        # Per API: the scan is partial (document-level issues), but its one API was read and classified in full.
        assert payload["sade.sensitive_analysis"]["code"]["status"] == "completed"
        assert originals(conn) == before
    analyze_staged(parent, rules={}, analysis_at="2026-11-08T01:00:00Z", database_url=url)
    with db.connect(url, autocommit=True) as conn:
        assert mapping_stale(conn, run)  # Same result UUID, different judgment fingerprint.
        assert judgments_stale(conn, backend_run)


def test_rule_engine_and_typed_upload_selection(database):
    url, parent, bundle, report, rules = prepared(database)
    saved = analyze_staged(parent, rules={}, analysis_at="2026-11-08T00:00:00Z", database_url=url)
    with db.connect(url, autocommit=True) as conn:
        # Identical UUIDs in distinct source tables are distinct targets.
        conn.execute("INSERT INTO staging.openapi_spec(id,source_ref,status,source,service,payload) "
                     "VALUES (%s,'{}','scanned','upload','customer',%s)",
                     (parent, Jsonb({"openapi": "3.0.3", "info": {"title": "customer", "version": "1"}, "paths": {}})))
        with conn.transaction():
            upload_report = {**report, "input_sha256": digest({"openapi": "3.0.3", "info": {"title": "customer", "version": "1"}, "paths": {}})}
            upload_id = save_result(conn, parent, upload_report, rules, [], target_type="openapi_spec", execution=begin_analysis(conn))
        loaded = read_staged(conn, parent, digest(rules), run_id="typed", upload_ids=[parent])
        assert loaded.used["code"]["judgment"]["id"] == saved["sensitive_result_id"]
        assert loaded.used["uploads"][0]["judgment"]["id"] == upload_id
        assert loaded.inputs.spec_uploads[0].sensitive == []
        missing = read_staged(conn, parent, "other-rule", run_id="other")
        assert missing.inputs.code_sensitive is None
        mismatch = read_staged(conn, parent, digest(rules), run_id="engine", engine_version="different")
        assert mismatch.inputs.code_sensitive is None


def test_mid_mapping_change_aborts_without_latest_switch(database, monkeypatch):
    url, parent, bundle, report, rules = prepared(database)
    analyze_staged(parent, rules={}, analysis_at="2026-11-08T00:00:00Z", database_url=url)
    from sade_analysis_worker.mapping import staging
    original = staging.build_results
    with db.connect(url, autocommit=True) as conn:
        previous, _ = map_staged(conn, parent, digest(rules))
        def changed(inputs, *, origin_address_sink=None):
            result = original(inputs, origin_address_sink=origin_address_sink)
            analyze_staged(parent, rules={}, analysis_at="2026-11-08T01:00:00Z", database_url=url)
            return result
        monkeypatch.setattr(staging, "build_results", changed)
        with pytest.raises(MappingRetryableError):
            map_staged(conn, parent, digest(rules), run_id="changed")
        assert conn.execute("SELECT run_id FROM result.run WHERE is_latest").fetchone()[0] == previous
        assert conn.execute("SELECT status FROM result.run WHERE run_id='changed'").fetchone()[0] == "failed"
        assert conn.execute("SELECT count(*) FROM result.inventory WHERE run_id='changed'").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM result.flow WHERE run_id='changed'").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM result.flow_client_ip WHERE run_id='changed'").fetchone()[0] == 0


@pytest.mark.parametrize("invalid", [False, True])
def test_queue_job_classifies_or_fails_without_corrupting_originals(database, invalid):
    url, parent, bundle, report, rules = prepared(database)
    with db.connect(url, autocommit=True) as conn:
        if invalid:
            # A real contract error; do not normalize it at the analyzer boundary.
            bundle["flow"]["scan"]["status"] = "invalid-status"
            conn.execute("UPDATE staging.code_flow SET payload=%s WHERE scan_id=%s",
                         (Jsonb(bundle["flow"]), bundle["inventory"]["scan"]["id"]))
        before = originals(conn)
        identifier = jobs.enqueue(conn, "sensitive_classify", {"target_type": "code_inventory", "target_id": parent}, created_by="test")
        result = process_one(conn, rules={})
        row = conn.execute("SELECT status,result_ref,error FROM ops.jobs WHERE id=%s", (identifier,)).fetchone()
        if invalid:
            assert result["status"] == "error" and row[0] == "failed"
            assert row[1] is None and row[2].startswith("ValueError")
            assert conn.execute("SELECT count(*) FROM staging.sensitive_result").fetchone()[0] == 0
        else:
            assert result["status"] == "done" and row[0] == "done"
            assert str(row[1]) == result["sensitive_result_id"]
            assert map_staged(conn, parent, digest(rules))[1]
        assert originals(conn) == before


def test_queue_lost_lease_cannot_publish(database, monkeypatch):
    url, parent, bundle, report, rules = prepared(database)
    from sade_code_worker.analysis.sensitive import worker
    original = worker.analyze
    with db.connect(url, autocommit=True) as conn:
        identifier = jobs.enqueue(conn, "sensitive_classify", {"target_type": "code_inventory", "target_id": parent}, created_by="test")
        def expire(*args, **kwargs):
            with db.connect(url) as other:
                other.execute("UPDATE ops.jobs SET lease_until=now()-interval '1 second' WHERE id=%s", (identifier,))
            return original(*args, **kwargs)
        monkeypatch.setattr(worker, "analyze", expire)
        assert process_one(conn, rules={})["status"] == "lost_lease"
        assert conn.execute("SELECT count(*) FROM staging.sensitive_result").fetchone()[0] == 0


def test_original_changed_after_analysis_is_not_joined_with_old_judgment(database):
    url, parent, bundle, report, rules = prepared(database)
    analyze_staged(parent, rules={}, analysis_at="2026-11-08T00:00:00Z", database_url=url)
    with db.connect(url, autocommit=True) as conn:
        bundle["inventory"]["apis"][0]["code"]["handler"] = "changed"
        conn.execute("UPDATE staging.code_inventory SET payload=%s WHERE id=%s", (Jsonb(bundle["inventory"]), parent))
        with pytest.raises(ValueError, match="different original inputs"):
            map_staged(conn, parent, digest(rules))


def test_legacy_completeness_and_failed_rows_remain_unknown_or_unclassified(database):
    url, parent, bundle, report, rules = prepared(database)
    with db.connect(url, autocommit=True) as conn:
        with conn.transaction():
            save_result(conn, parent, {**report, "status": "completed"}, rules, [])  # No historic coverage metadata.
        loaded = read_staged(conn, parent, digest(rules), run_id="legacy")
        assert loaded.inputs.code_analysis["status"] == "unknown"
        # Applied historic records have no precomputed fingerprint. Compare
        # them on the server without returning detailed field decisions.
        conn.execute("UPDATE staging.sensitive_result SET analysis=analysis-'fingerprint'")
        historic = read_staged(conn, parent, digest(rules), run_id="historic")
        assert historic.inputs.code_analysis["status"] == "unknown"
        assert historic.used["code"]["judgment"]["sha256"]
        conn.execute("UPDATE staging.sensitive_result SET status='failed'")
        failed = read_staged(conn, parent, digest(rules), run_id="failed")
        assert failed.inputs.code_sensitive is None and failed.inputs.code_analysis["status"] == "failed"


def test_result_api_keeps_partial_and_detects_same_id_reanalysis(database):
    url, parent, bundle, report, rules = prepared(database)
    from fastapi import Response
    from sade_backend.api.results import _status
    from sade_backend.models import ApiDetail
    analyze_staged(parent, rules={}, analysis_at="2026-11-08T00:00:00Z", database_url=url)
    with db.connect(url, autocommit=True) as conn:
        run, _ = map_staged(conn, parent, digest(rules))
        payload = conn.execute("SELECT payload FROM result.inventory WHERE run_id=%s", (run,)).fetchone()[0]
        api = ApiDetail.model_validate({**payload, "api_ref": "test"})
        assert api.sensitive_analysis["code"].status == "completed"  # per API, see above
        assert api.sensitive_state == "analyzed"
    with psycopg.connect(url, autocommit=True, row_factory=dict_row) as api_conn:
        assert not _status(api_conn, Response(), None).results_stale
        analyze_staged(parent, rules={}, analysis_at="2026-11-08T01:00:00Z", database_url=url)
        assert _status(api_conn, Response(), None).results_stale


def test_unclassified_selection_cannot_gain_judgment_during_publication(database):
    url, parent, bundle, report, rules = prepared(database)
    with db.connect(url) as reader:
        loaded = read_staged(reader, parent, digest(rules), run_id="no-judgment", lock=True)
        assert loaded.inputs.code_sensitive is None
        with db.connect(url) as writer:
            writer.execute("SET LOCAL lock_timeout='100ms'")
            with pytest.raises(psycopg.errors.LockNotAvailable):
                save_result(writer, UUID(parent).hex.upper(), report, rules, [], execution=begin_analysis(writer))
            writer.rollback()
        reader.commit()
    with db.connect(url) as writer:
        save_result(writer, parent, report, rules, [], execution=begin_analysis(writer))


def test_processing_batches_renew_lease_without_a_total_runtime_cutoff(database, monkeypatch):
    url, parent, bundle, report, rules = prepared(database)
    from itertools import count
    from sade_code_worker.analysis.sensitive import worker
    clock = count(0, 31)
    monkeypatch.setattr(worker, "monotonic", lambda: next(clock))
    renewed = []
    original = jobs.heartbeat
    def heartbeat(*args, **kwargs):
        renewed.append(True)
        return original(*args, **kwargs)
    monkeypatch.setattr(jobs, "heartbeat", heartbeat)
    with db.connect(url, autocommit=True) as conn:
        jobs.enqueue(conn, "sensitive_classify", {"target_type": "code_inventory", "target_id": parent}, created_by="test")
        assert process_one(conn, rules={})["status"] == "done"
        assert len(renewed) >= 2


def test_execution_failure_does_not_publish_incomplete_coverage_or_erase_result(database, monkeypatch):
    url, parent, bundle, report, rules = prepared(database)
    from sade_code_worker.analysis.sensitive import worker
    analyze_staged(parent, rules={}, analysis_at="2026-11-08T00:00:00Z", database_url=url)
    def failed(*args, **kwargs):
        raise MemoryError("simulated resource failure")
    monkeypatch.setattr(worker, "analyze", failed)
    with db.connect(url, autocommit=True) as conn:
        before = conn.execute("SELECT * FROM staging.sensitive_result").fetchall()
        identifier = jobs.enqueue(conn, "sensitive_classify", {"target_type": "code_inventory", "target_id": parent}, created_by="test")
        assert process_one(conn, rules={})["status"] == "error"
        assert conn.execute("SELECT status FROM ops.jobs WHERE id=%s", (identifier,)).fetchone()[0] == "failed"
        assert conn.execute("SELECT * FROM staging.sensitive_result").fetchall() == before
