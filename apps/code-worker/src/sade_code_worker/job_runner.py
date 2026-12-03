"""Run one pinned CodeScan job under a heartbeat-backed lease."""

import logging
import os
import re
import threading
import time
from collections.abc import Callable
from pathlib import Path
from uuid import uuid4

import httpx
import psycopg
from psycopg.types.json import Jsonb

from sade_common import db, deployment_sources, jobs
from sade_common import mapping_jobs
from sade_code_worker.analysis.sensitive.worker import run_sensitive_classify
from sade_code_worker.credential_provider import get_credential
from sade_code_worker.github_build_artifact import add_build_artifact
from sade_code_worker.github_source_reader import GitHubSourceReader
from sade_code_worker.upload_source_reader import UploadSourceReader
from sade_code_worker.result_publisher import publish
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.analysis.sensitive.saved_rules import read as read_saved_rules
from sade_code_worker.scan.artifact_builder import build_failed_artifacts

log = logging.getLogger(__name__)


class PermanentScanError(RuntimeError):
    pass


def _heartbeat_loop(stop: threading.Event, lost: threading.Event, job_id: str,
                    token: str, stage: list[str], conn: psycopg.Connection) -> None:
    try:
        while not stop.wait(30):
            if not jobs.heartbeat(conn, job_id, token, stage=stage[0]):
                lost.set()
                return
    except psycopg.Error:
        log.exception("heartbeat failed for job %s", job_id)
        lost.set()


def _set_stage(conn: psycopg.Connection, job_id: str, token: str,
               stage: list[str], value: str, progress: int) -> None:
    stage[0] = value
    if not jobs.heartbeat(conn, job_id, token, stage=value, progress=progress):
        raise jobs.LostLease(job_id)


def upload_file(payload: dict) -> Path | None:
    """The zip an upload scan reads, in the volume the backend writes to; None for a repository scan."""
    upload_id = payload.get("upload_id")
    if not upload_id:
        return None
    if not re.fullmatch(r"[0-9a-f-]{36}", str(upload_id)):
        raise PermanentScanError("Invalid upload id")
    return Path(os.environ.get("SADE_CODE_UPLOAD_DIR", "/var/lib/sade/code-uploads")) / f"{upload_id}.zip"


def discard_upload(payload: dict) -> None:
    """Delete an upload scan's zip once its job is done for good: a retry before that reads it again."""
    try:
        upload = upload_file(payload)
    except PermanentScanError:
        return
    if upload is not None:
        upload.unlink(missing_ok=True)


def _set_detail(conn: psycopg.Connection, job_id: str, token: str, detail: dict) -> None:
    """What the source step found, for the progress screen: the scanned commit, files chosen and read so far, and
    after reading, the read method and the files that could not be read."""
    conn.execute("UPDATE ops.jobs SET detail=%s WHERE id=%s AND lease_token=%s AND status='running'",
                 (Jsonb(detail), job_id, token))


def run_code_scan(conn: psycopg.Connection, job: dict,
                  *, reader_factory: Callable[[str, str], GitHubSourceReader] = GitHubSourceReader,
                  heartbeat_conn: psycopg.Connection | None = None) -> None:
    job_id, token = str(job["id"]), str(job["lease_token"])
    payload = job["payload"]
    stage = ["source"]
    reader = None
    stop, lost = threading.Event(), threading.Event()
    own_heartbeat = heartbeat_conn is None
    if heartbeat_conn is None:
        heartbeat_conn = db.connect(autocommit=True)
    heartbeat_thread = threading.Thread(target=_heartbeat_loop,
        args=(stop, lost, job_id, token, stage, heartbeat_conn), daemon=True)
    heartbeat_thread.start()
    reported = 10
    ended = False   # the job reached its last state (done or failed for good), so its upload is no longer needed

    def report(value: int, phase: str) -> None:
        nonlocal reported
        value = min(89, max(reported, value))
        if value > reported:
            _set_stage(heartbeat_conn, job_id, token, stage, phase, value)
            reported = value

    try:
        _set_stage(heartbeat_conn, job_id, token, stage, "source", 10)
        upload = upload_file(payload)
        if upload is not None:
            # code uploaded from a computer (zip or folder): no connection, no commit
            if not upload.is_file():
                raise PermanentScanError("The uploaded code is no longer available")
            reader = UploadSourceReader(upload)
            commit = None
        else:
            base_url, credential = get_credential(conn, payload["source_id"])
            reader = reader_factory(base_url, credential)
            commit = payload.get("commit")
            if not commit:
                resolved = reader.resolve_branch(payload["repo"], payload["branch"])
                commit = jobs.pin_commit(conn, job_id, token, resolved)
        report(20, "source")
        detail: dict = {}
        counting: dict = {}
        if isinstance(reader, (GitHubSourceReader, UploadSourceReader)):
            if isinstance(reader, GitHubSourceReader):
                try:
                    detail["commit"] = reader.commit_info(payload["repo"], commit)
                except (httpx.HTTPError, ValueError):
                    detail["commit"] = {"sha": commit.lower()}   # the commit is pinned either way; its details are extra
            _set_detail(heartbeat_conn, job_id, token, detail)
            last = [0.0]

            def count(identified: int, read: int) -> None:
                # at most once a second; the final counts are written with the read report below
                if time.monotonic() - last[0] < 1:
                    return
                last[0] = time.monotonic()
                _set_detail(heartbeat_conn, job_id, token, {**detail, "files": {"identified": identified, "read": read}})
            counting = {"on_count": count}
        snapshot = reader.read(payload["repo"], commit, payload.get("scan_root"),
                               on_progress=lambda fraction: report(20 + int(35 * fraction), "source"),
                               **counting,
                               **({"declaration": payload["routing_declaration"]}
                                  if payload.get("routing_declaration") is not None else {}))
        if isinstance(reader, (GitHubSourceReader, UploadSourceReader)):
            _set_detail(heartbeat_conn, job_id, token, {**detail, "fetch": snapshot.fetch})
        if payload.get("config"):
            # the external configuration repository (A8): same connection, its yml / properties at one commit
            from sade_code_worker.config_repository import attach_config_repository
            snapshot = attach_config_repository(reader, snapshot, payload["config"])
        if lost.is_set():
            raise jobs.LostLease(job_id)
        _set_stage(heartbeat_conn, job_id, token, stage, "parse", 55)
        reported = 55
        if isinstance(reader, GitHubSourceReader):
            workflow_artifacts = payload.get("workflow_artifacts")
            pinned_index = (workflow_artifacts or {}).get("ci_index_id") is not None
            link = None if pinned_index else deployment_sources.lookup(conn, payload["source_id"], payload["repo"])
            if link is None or link[1] == snapshot.repo.lower():
                snapshot = add_build_artifact(reader, snapshot, deployment_repo=link[1] if link else None,
                                              pinned_build=payload.get("build"), branch=payload.get("branch"),
                                              workflow_artifacts=workflow_artifacts)
            else:
                deployment_reader = None
                try:
                    try:
                        deployment_base, deployment_token = get_credential(conn, link[0])
                    except ValueError:
                        # The connection may have been removed after the link was read.
                        pass
                    else:
                        deployment_reader = GitHubSourceReader(deployment_base, deployment_token)
                    snapshot = add_build_artifact(reader, snapshot, deployment_repo=link[1],
                                                  deployment_reader=deployment_reader, pinned_build=payload.get("build"),
                                                  workflow_artifacts=workflow_artifacts,
                                                  branch=payload.get("branch"))
                finally:
                    if deployment_reader is not None:
                        deployment_reader.close()
        # the team's saved Data Types rules decide which fields privacy flows follow (built-in rules when unreadable)
        saved_rules, _ = read_saved_rules(conn)
        artifacts = scan_snapshot(snapshot, payload["scan_id"], sensitive_rules=saved_rules, build=payload.get("build"),
                                  profiles=payload.get("profiles"),
                                  profiles_framework=payload.get("profiles_framework"),
                                  routing_declaration=payload.get("routing_declaration"),
                                  on_progress=lambda fraction: report(55 + int(34 * fraction), "parse"),
                                  history_reader=reader if hasattr(reader, "list_file_commits")
                                  and hasattr(reader, "read_file_at_commit")
                                  and hasattr(reader, "file_status_at_commit") else None)
        _set_stage(heartbeat_conn, job_id, token, stage, "save", 90)
        next_jobs: list[tuple[str, dict, str]] = []

        def write_result(tx: psycopg.Connection) -> None:
            mapping_jobs.lock_inputs(tx)
            inventory_id = publish(tx, job, artifacts)
            next_jobs.append(("sensitive_classify",
                {"target_type": "code_inventory", "target_id": inventory_id},
                f"sensitive_classify:code:{inventory_id}"))
            next_jobs.append(mapping_jobs.REQUEST)

        status = artifacts["code_inventory.json"]["scan"]["status"]
        if not jobs.finish(conn, job_id, token, status="failed" if status == "failed" else "done",
                           result_ref=payload["scan_id"], write_result=write_result,
                           next_jobs=next_jobs):
            raise jobs.LostLease(job_id)
        ended = True
    except jobs.LostLease:
        log.warning("lost lease for code scan %s", job_id)
    except Exception as exc:
        # No token or source contents in the persisted error.
        if isinstance(exc, httpx.HTTPStatusError):
            rate_limited = exc.response.status_code == 403 and (
                exc.response.headers.get("x-ratelimit-remaining") == "0" or
                "retry-after" in exc.response.headers)
            retryable = rate_limited or exc.response.status_code in {408, 429} or exc.response.status_code >= 500
            detail = f"GitHub API returned HTTP {exc.response.status_code}"
            retry_after = exc.response.headers.get("retry-after", "")
            delay_seconds = int(retry_after) if retry_after.isdigit() else None
        else:
            retryable = not isinstance(exc, (ValueError, KeyError, PermanentScanError))
            detail = type(exc).__name__
            delay_seconds = None
        log.warning("code scan %s failed: %s", job_id, detail)
        try:
            if not retryable or job["attempts"] >= job["max_attempts"]:
                current = conn.execute("SELECT payload FROM ops.jobs WHERE id=%s", (job_id,)).fetchone()
                current_payload = current[0] if current else payload
                failed = build_failed_artifacts(payload["repo"], payload["scan_id"],
                                                 current_payload.get("commit"), detail)
                ended = jobs.finish(conn, job_id, token, status="failed", result_ref=payload["scan_id"],
                                    error=detail, write_result=lambda tx: publish(tx, job, failed))
            else:
                jobs.retry_or_fail(conn, job_id, token, detail, retryable=True,
                                   delay_seconds=delay_seconds)
        except psycopg.Error:
            log.exception("could not record failure for code scan %s", job_id)
    finally:
        stop.set()
        heartbeat_thread.join()
        if own_heartbeat:
            heartbeat_conn.close()
        if reader is not None and hasattr(reader, "close"):
            reader.close()
        if ended:
            discard_upload(payload)


def exhausted(tx, job):
    """A job whose every attempt was lost (for example to restarts) ends here as failed."""
    if job["kind"] == "sensitive_classify":
        mapping_jobs.lock_inputs(tx)
        mapping_jobs.request(tx, parent_job_id=str(job["id"]))
    elif job["kind"] == "code_scan":
        discard_upload(job["payload"])


def process_one(conn, *, rules=None, worker_id="code-worker", heartbeat_conn=None, reader_factory=GitHubSourceReader):
    job = jobs.claim(conn, ["code_scan", "sensitive_classify"], worker_id, on_exhausted=exhausted)
    if job is None:
        return None
    if job["kind"] == "code_scan":
        run_code_scan(conn, job, reader_factory=reader_factory, heartbeat_conn=heartbeat_conn)
    else:
        # Independent renewal covers validation, DB waits and a long single field,
        # in addition to the analyzer's cooperative progress callbacks.
        stop, lost = threading.Event(), threading.Event()
        own = heartbeat_conn is None
        heartbeat_conn = heartbeat_conn or db.connect(autocommit=True)
        thread = threading.Thread(target=_heartbeat_loop,
            args=(stop, lost, str(job["id"]), str(job["lease_token"]), ["classify"], heartbeat_conn), daemon=True)
        thread.start()
        try:
            run_sensitive_classify(conn, job, rules=rules or {})
        finally:
            stop.set()
            thread.join()
            if own:
                heartbeat_conn.close()
    return job


def run_forever(stop: threading.Event, *, rules=None) -> None:
    worker_id = f"code-worker-{uuid4()}"
    with db.connect(autocommit=True) as work, db.connect(autocommit=True) as listen, db.connect(autocommit=True) as heartbeat_conn:
        listen.execute("LISTEN jobs_ready")
        while not stop.is_set():
            job = process_one(work, rules=rules, worker_id=worker_id, heartbeat_conn=heartbeat_conn)
            if job is not None:
                continue
            # LISTEN is only a wake-up hint; the next loop always polls the table.
            for _ in listen.notifies(timeout=30, stop_after=1):
                break
