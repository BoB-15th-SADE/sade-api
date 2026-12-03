"""Run with SADE_DATABASE_URL pointed at a disposable PostgreSQL database."""

import os
from uuid import uuid4

import pytest
from cryptography.fernet import Fernet

from sade_common import db, jobs
from sade_common.secrets import encrypt
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker import job_runner
from sade_code_worker.job_runner import run_code_scan


pytestmark = pytest.mark.skipif("SADE_DATABASE_URL" not in os.environ,
                                reason="requires disposable PostgreSQL")


class FakeReader:
    def __init__(self, base_url, token):
        assert token == "test-token"

    def resolve_branch(self, repo, branch):
        return "a" * 40

    def read(self, repo, commit, scan_root, *, on_progress=None):
        assert commit == "a" * 40
        if on_progress:
            on_progress(0.5)
        return SourceSnapshot(repo, "https://github.com/" + repo, commit, scan_root, {
            "app/src/main/resources/application.yml": "spring:\n  application:\n    name: app\n",
            "app/src/main/java/x/C.java": "@RestController class C { @GetMapping(\"/ok\") String ok() { return \"ok\"; } }",
        })


class RefusedReader(FakeReader):
    def resolve_branch(self, repo, branch):
        raise ValueError("invalid source")


class MovedBranchReader(FakeReader):
    def resolve_branch(self, repo, branch):
        raise AssertionError("a pinned retry must not read the moved branch")


def test_enqueue_returns_existing_queued_job_id():
    key = "integration-" + str(uuid4())
    with db.connect(autocommit=True) as conn, conn.transaction():
        first_id = jobs.enqueue(conn, "mapping", {}, created_by="backend", dedupe_key=key)
        second_id = jobs.enqueue(conn, "mapping", {}, created_by="backend", dedupe_key=key)
        count = conn.execute("SELECT count(*) FROM ops.jobs WHERE dedupe_key=%s", (key,)).fetchone()[0]
    assert second_id == first_id
    assert count == 1


def test_code_scan_commits_artifacts_and_next_job(monkeypatch):
    monkeypatch.setenv("SADE_SECRET_KEY", Fernet.generate_key().decode())
    updates = []
    set_stage = job_runner._set_stage

    def record_stage(conn, job_id, token, stage, value, progress):
        updates.append(progress)
        set_stage(conn, job_id, token, stage, value, progress)

    monkeypatch.setattr(job_runner, "_set_stage", record_stage)
    source_id, scan_id = str(uuid4()), str(uuid4())
    with db.connect(autocommit=True) as conn:
        with conn.transaction():
            conn.execute("INSERT INTO ops.connection(id,provider,base_url) VALUES (%s,'github','https://github.com')", (source_id,))
            conn.execute("INSERT INTO ops.secrets(connection_id,token_ciphertext) VALUES (%s,%s)",
                         (source_id, encrypt("test-token")))
            job_id = jobs.enqueue(conn, "code_scan", {"source_id": source_id, "repo": "acme/app",
                "branch": "main", "scan_id": scan_id}, created_by="backend")
        job = jobs.claim(conn, ["code_scan"], "integration")
        assert str(job["id"]) == job_id
        run_code_scan(conn, job, reader_factory=FakeReader)
        assert updates == sorted(updates) and updates[0] == 10 and updates[-1] == 90
        assert any(30 < value < 90 for value in updates)
        row = conn.execute("SELECT status,result_ref,payload->>'commit' FROM ops.jobs WHERE id=%s", (job_id,)).fetchone()
        assert row == ("done", scan_id, "a" * 40)
        inv = conn.execute("SELECT id,payload FROM staging.code_inventory WHERE job_id=%s", (job_id,)).fetchone()
        assert inv[1]["apis"][0]["path"] == "/ok"
        assert conn.execute("SELECT count(*) FROM staging.code_flow WHERE job_id=%s", (job_id,)).fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM staging.openapi_spec WHERE job_id=%s", (job_id,)).fetchone()[0] == 1
        nxt = conn.execute("SELECT status,payload,dedupe_key FROM ops.jobs WHERE parent_job_id=%s AND kind='sensitive_classify'", (job_id,)).fetchone()
        assert nxt == ("queued", {"target_type": "code_inventory", "target_id": str(inv[0])},
                       f"sensitive_classify:code:{inv[0]}")
        # A preceding scan may already own the coalesced queued mapping row.
        assert conn.execute("SELECT count(*) FROM ops.jobs WHERE kind='mapping' AND status='queued' "
                            "AND dedupe_key='mapping:main'").fetchone()[0] == 1
        assert not jobs.finish(conn, job_id, str(job["lease_token"]), status="done")


def test_failed_write_rolls_back_job_and_next_job():
    with db.connect(autocommit=True) as conn:
        with conn.transaction():
            job_id = jobs.enqueue(conn, "code_scan", {"scan_id": str(uuid4())}, created_by="backend")
        job = jobs.claim(conn, ["code_scan"], "integration")

        def broken(tx):
            tx.execute("INSERT INTO ops.jobs(kind,created_by) VALUES ('x','worker')")
            raise RuntimeError("save failed")

        with pytest.raises(RuntimeError):
            jobs.finish(conn, job_id, str(job["lease_token"]), status="done",
                        write_result=broken, next_jobs=[("sensitive_classify", {}, None)])
        assert conn.execute("SELECT status FROM ops.jobs WHERE id=%s", (job_id,)).fetchone()[0] == "running"
        assert conn.execute("SELECT count(*) FROM ops.jobs WHERE parent_job_id=%s", (job_id,)).fetchone()[0] == 0
        assert jobs.retry_or_fail(conn, job_id, str(job["lease_token"]), "test", retryable=False)


def test_old_lease_cannot_replace_pinned_sha():
    with db.connect(autocommit=True) as conn:
        with conn.transaction():
            job_id = jobs.enqueue(conn, "code_scan", {"scan_id": str(uuid4())}, created_by="backend")
        first = jobs.claim(conn, ["code_scan"], "first", lease_seconds=1)
        jobs.pin_commit(conn, job_id, str(first["lease_token"]), "b" * 40)
        conn.execute("UPDATE ops.jobs SET lease_until=now()-interval '1 second' WHERE id=%s", (job_id,))
        second = jobs.claim(conn, ["code_scan"], "second")
        assert second["payload"]["commit"] == "b" * 40
        with pytest.raises(jobs.LostLease):
            jobs.pin_commit(conn, job_id, str(first["lease_token"]), "c" * 40)
        assert not jobs.finish(conn, job_id, str(first["lease_token"]), status="done")
        assert jobs.finish(conn, job_id, str(second["lease_token"]), status="done")


def test_code_scan_retry_reads_the_saved_commit_after_branch_moves(monkeypatch):
    monkeypatch.setenv("SADE_SECRET_KEY", Fernet.generate_key().decode())
    source_id, scan_id = str(uuid4()), str(uuid4())
    with db.connect(autocommit=True) as conn:
        with conn.transaction():
            conn.execute("INSERT INTO ops.connection(id,provider,base_url) VALUES (%s,'github','https://github.com')", (source_id,))
            conn.execute("INSERT INTO ops.secrets(connection_id,token_ciphertext) VALUES (%s,%s)",
                         (source_id, encrypt("test-token")))
            job_id = jobs.enqueue(conn, "code_scan", {"source_id": source_id, "repo": "acme/app",
                "branch": "main", "scan_id": scan_id}, created_by="backend")
        first = jobs.claim(conn, ["code_scan"], "first", lease_seconds=1)
        jobs.pin_commit(conn, job_id, str(first["lease_token"]), "a" * 40)
        conn.execute("UPDATE ops.jobs SET lease_until=now()-interval '1 second' WHERE id=%s", (job_id,))
        second = jobs.claim(conn, ["code_scan"], "second")
        run_code_scan(conn, second, reader_factory=MovedBranchReader)
        assert conn.execute("SELECT status,payload->>'commit' FROM ops.jobs WHERE id=%s", (job_id,)).fetchone() == ("done", "a" * 40)
        assert conn.execute("SELECT commit FROM staging.code_inventory WHERE job_id=%s", (job_id,)).fetchone()[0] == "a" * 40


def test_retry_is_superseded_by_new_queued_dedupe_job():
    key = "integration-" + str(uuid4())
    kind = "mapping-" + str(uuid4())
    with db.connect(autocommit=True) as conn:
        with conn.transaction():
            first_id = jobs.enqueue(conn, kind, {}, created_by="backend", dedupe_key=key)
        first = jobs.claim(conn, [kind], "first")
        with conn.transaction():
            second_id = jobs.enqueue(conn, kind, {}, created_by="backend", dedupe_key=key)
        assert first_id != second_id
        assert jobs.retry_or_fail(conn, first_id, str(first["lease_token"]), "temporary")
        assert conn.execute("SELECT status,superseded_by FROM ops.jobs WHERE id=%s",
                            (first_id,)).fetchone() == ("superseded", first["id"].__class__(second_id))
        assert conn.execute("SELECT status FROM ops.jobs WHERE id=%s", (second_id,)).fetchone()[0] == "queued"


def test_permanent_source_failure_publishes_failed_artifacts_without_next_job(monkeypatch):
    monkeypatch.setenv("SADE_SECRET_KEY", Fernet.generate_key().decode())
    source_id, scan_id = str(uuid4()), str(uuid4())
    with db.connect(autocommit=True) as conn:
        with conn.transaction():
            conn.execute("INSERT INTO ops.connection(id,provider,base_url) VALUES (%s,'github','https://github.com')", (source_id,))
            conn.execute("INSERT INTO ops.secrets(connection_id,token_ciphertext) VALUES (%s,%s)",
                         (source_id, encrypt("test-token")))
            job_id = jobs.enqueue(conn, "code_scan", {"source_id": source_id, "repo": "acme/app",
                "branch": "main", "scan_id": scan_id}, created_by="backend")
        job = jobs.claim(conn, ["code_scan"], "integration")
        run_code_scan(conn, job, reader_factory=RefusedReader)
        assert conn.execute("SELECT status,result_ref FROM ops.jobs WHERE id=%s", (job_id,)).fetchone() == ("failed", scan_id)
        artifact = conn.execute("SELECT commit,scan_status,payload FROM staging.code_inventory WHERE job_id=%s",
                                (job_id,)).fetchone()
        assert artifact[0] is None and artifact[1] == "failed"
        assert artifact[2]["scan"]["issues"][0]["code"] == "SCAN_FAILED"
        assert conn.execute("SELECT count(*) FROM ops.jobs WHERE parent_job_id=%s", (job_id,)).fetchone()[0] == 0


def _upload_scan(conn, tmp_path, monkeypatch):
    import zipfile
    monkeypatch.setenv("SADE_CODE_UPLOAD_DIR", str(tmp_path))
    upload_id, scan_id = str(uuid4()), str(uuid4())
    with zipfile.ZipFile(tmp_path / f"{upload_id}.zip", "w") as archive:
        archive.writestr("app/src/main/java/x/C.java",
                         '@RestController class C { @GetMapping("/ok") String ok() { return "ok"; } }')
    with conn.transaction():
        job_id = jobs.enqueue(conn, "code_scan", {"source_id": "upload", "upload_id": upload_id,
            "repo": "upload/app", "branch": None, "scan_root": None, "scan_id": scan_id}, created_by="backend")
    return job_id, tmp_path / f"{upload_id}.zip"


def test_an_upload_scan_retry_reads_the_zip_again_and_the_finished_scan_deletes_it(tmp_path, monkeypatch):
    # The first attempt dies after reading the zip (a restart or an error); the retry must still find it.
    scan = job_runner.scan_snapshot
    calls = []

    def first_attempt_dies(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("worker stopped")
        return scan(*args, **kwargs)

    monkeypatch.setattr(job_runner, "scan_snapshot", first_attempt_dies)
    with db.connect(autocommit=True) as conn:
        job_id, upload = _upload_scan(conn, tmp_path, monkeypatch)
        run_code_scan(conn, jobs.claim(conn, ["code_scan"], "first"))
        assert conn.execute("SELECT status FROM ops.jobs WHERE id=%s", (job_id,)).fetchone()[0] == "queued"
        assert upload.is_file()
        conn.execute("UPDATE ops.jobs SET run_after=now() WHERE id=%s", (job_id,))
        run_code_scan(conn, jobs.claim(conn, ["code_scan"], "second"))
        assert conn.execute("SELECT status FROM ops.jobs WHERE id=%s", (job_id,)).fetchone()[0] == "done"
        assert not upload.exists()

