"""Lease-safe main-view mapping on the existing jobs queue."""
import hashlib
import json
import threading
from uuid import UUID

import psycopg
from psycopg.types.json import Jsonb

from sade_common import db, jobs, mapping_jobs
from .build import build_results
from .ip_spool import OriginAddressSpool
from .model import MappingRetryableError
from .priority import RULE_VERSION
from .spec_conversion import convert_uploaded_spec
from .staging import read_main
from .store import fail_run, new_run_id, save_results, start_run


# Mapping errors the mapper raises on purpose, about the inputs a person chose. Their text names no log value,
# so it is kept for the status screen; any other error stays "mapping failed".
KNOWN_FAILURES = ("Ambiguous service ownership: ", "Ambiguous scan request order", "Code input has no repository scope")


def failure_text(error: Exception) -> str:
    message = str(error)
    if isinstance(error, ValueError) and message.startswith(KNOWN_FAILURES) and len(message) <= 300:
        return f"{type(error).__name__}: {message}"
    return type(error).__name__ + ": mapping failed"


def _renew(stop, conn, job):
    while not stop.wait(30):
        try:
            if not jobs.heartbeat(conn, str(job["id"]), str(job["lease_token"]), stage="mapping"):
                return
        except psycopg.Error:
            return  # Publication always checks the valid lease again.


def process_one(conn, *, worker_id="analysis-worker", heartbeat_conn=None, build=build_results, count_calls=None):
    def exhausted(tx, job):
        if job["kind"] == "spec_convert":
            tx.execute("""UPDATE staging.openapi_spec SET conversion_status='failed'
                WHERE job_id=%s AND conversion_status='pending'""", (job["id"],))

    job = jobs.claim(conn, ["mapping", "spec_convert"], worker_id, on_exhausted=exhausted)
    if job is None:
        return None
    if job["kind"] == "spec_convert":
        return run_spec_convert_job(conn, job)
    return run_mapping_job(conn, job, heartbeat_conn=heartbeat_conn, build=build, count_calls=count_calls)


def run_spec_convert_job(conn, job):
    job_id, token = str(job["id"]), str(job["lease_token"])
    row_id = None
    try:
        row_id = str(UUID(job["payload"]["spec_id"]))
        row = conn.execute("""SELECT payload,logical_spec_id,original_bytes,original_sha256,conversion_status
            FROM staging.openapi_spec WHERE id=%s AND source='upload' AND job_id=%s""",
            (row_id, job_id)).fetchone()
        if row is None or row[4] != "pending":
            raise ValueError("Uploaded specification is not pending conversion")
        original, logical_id, raw, sha, _ = row
        if hashlib.sha256(raw).hexdigest() != sha or json.loads(raw) != original:
            raise ValueError("Uploaded original differs from the staged document")
        converted = convert_uploaded_spec(original, str(logical_id), sha)

        def publish(tx):
            mapping_jobs.lock_inputs(tx)
            current = tx.execute("""SELECT original_sha256,conversion_status FROM staging.openapi_spec
                WHERE id=%s AND job_id=%s FOR UPDATE""", (row_id, job_id)).fetchone()
            if current != (sha, "pending"):
                raise ValueError("Uploaded specification changed during conversion")
            tx.execute("""UPDATE staging.openapi_spec SET payload=%s,conversion_status='converted'
                WHERE id=%s""", (Jsonb(converted), row_id))

        if not jobs.finish(conn, job_id, token, status="done", result_ref=row_id, write_result=publish,
                next_jobs=[('sensitive_classify', {'target_type': 'openapi_spec', 'target_id': row_id},
                            f'sensitive_classify:spec:{row_id}')]):
            raise jobs.LostLease(job_id)
        return {"job_id": job_id, "status": "done", "spec_id": row_id}
    except jobs.LostLease:
        return {"job_id": job_id, "status": "lost_lease"}
    except Exception as error:
        retryable = isinstance(error, (psycopg.OperationalError, psycopg.InterfaceError))
        if jobs.retry_or_fail(conn, job_id, token, type(error).__name__ + ": conversion failed",
                              retryable=retryable):
            with conn.transaction():
                if conn.execute("SELECT status FROM ops.jobs WHERE id=%s", (job_id,)).fetchone()[0] == "failed":
                    conn.execute("UPDATE staging.openapi_spec SET conversion_status='failed' WHERE id=%s", (row_id,))
        return {"job_id": job_id, "status": "error", "error_type": type(error).__name__}


def run_mapping_job(conn, job, *, heartbeat_conn=None, build=build_results, count_calls=None):
    job_id, token = str(job["id"]), str(job["lease_token"])
    stop = threading.Event()
    own = heartbeat_conn is None
    heartbeat_conn = heartbeat_conn or db.connect(autocommit=True)
    thread = threading.Thread(target=_renew, args=(stop, heartbeat_conn, job), daemon=True)
    thread.start()
    run_id = None
    try:
        with conn.transaction():
            loaded = read_main(conn, run_id=new_run_id(), lock=True)
        run_id = loaded.inputs.run_id
        window = (loaded.inputs.log_inventory or {}).get("sade.window")
        start_run(conn, run_id, loaded.used, loaded.settings_version, window, priority_rule_version=RULE_VERSION)
        with OriginAddressSpool() as addresses:
            inventory, flow = build(loaded.inputs, count_calls, origin_address_sink=addresses)

            def publish(tx):
                mapping_jobs.lock_inputs(tx)

                def unchanged(tx):
                    current = read_main(tx, run_id=run_id, lock=True)
                    if current.used != loaded.used or current.settings_version != loaded.settings_version:
                        raise MappingRetryableError("Main inputs changed during mapping")
                save_results(tx, run_id, inventory, flow, before_save=unchanged, origin_address_rows=addresses)

            if not jobs.finish(conn, job_id, token, status="done", result_ref=run_id, write_result=publish):
                raise jobs.LostLease(job_id)
        return {"job_id": job_id, "status": "done", "run_id": run_id}
    except Exception as error:
        if run_id:
            fail_run(conn, run_id)
        if isinstance(error, jobs.LostLease):
            return {"job_id": job_id, "status": "lost_lease"}
        jobs.retry_or_fail(conn, job_id, token, failure_text(error),
            retryable=isinstance(error, (MappingRetryableError, psycopg.OperationalError, psycopg.InterfaceError)))
        return {"job_id": job_id, "status": "error", "error_type": type(error).__name__}
    finally:
        stop.set()
        thread.join()
        if own:
            heartbeat_conn.close()
