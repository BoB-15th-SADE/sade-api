"""One lease-safe sensitive_classify job. Does not run or modify CodeScan.

python -m sade_code_worker.analysis.sensitive.worker [--rules rules.json]
Processes at most one queued code-inventory or uploaded-spec classification. The rules are the newest saved
Data Types rules (ops.sensitive_rules), read when the job starts; --rules (else the built-in types) only when
those cannot be read.
"""
import argparse
from datetime import datetime, timezone
import json
from time import monotonic
from traceback import extract_tb
from uuid import UUID

import psycopg

from sade_common import db, jobs
from sade_common import mapping_jobs
from sade_common.tables.code_sensitive import digest
from psycopg.types.json import Jsonb
from sade_common.tables.code_sensitive import read_bundle, read_uploaded_spec, save_result
from .pipeline import analyze, _for_storage
from .validation import read_json, InputContractError
from .rules import validate_config
from . import saved_rules
from .uploaded import analyze_uploaded_spec


def failure_detail(error):
    """Keep the failing function, but never persist source values or exception text."""
    if isinstance(error, InputContractError):
        return str(error)  # Structured artifact and JSON Pointer, without source values.
    frames = extract_tb(error.__traceback__)
    function = next((frame.name for frame in reversed(frames)
                     if 'sade_code_worker/analysis/sensitive/' in frame.filename.replace('\\', '/')), None)
    where = f' in {function}' if function and function.isidentifier() and len(function) <= 80 else ''
    return f'{type(error).__name__}: classification failed{where}'


def process_one(conn, *, rules, worker_id="sensitive-classify", analysis_at=None):
    """Caller supplies its rule snapshot and an autocommit connection.

    Invalid input fails the job without publishing a judgment. Publication,
    result reference and job completion share the valid-lease transaction.
    """
    if not conn.autocommit:
        raise ValueError("Classification executor requires an autocommit connection")
    job = jobs.claim(conn, ["sensitive_classify"], worker_id)
    if job is None:
        return None
    return run_sensitive_classify(conn, job, rules=rules, analysis_at=analysis_at)


def run_sensitive_classify(conn, job, *, rules, analysis_at=None):
    """Execute an already claimed job, also used by the default code-worker."""
    if not conn.autocommit:
        raise ValueError("Classification executor requires an autocommit connection")
    job_id, token = str(job["id"]), str(job["lease_token"])
    try:
        with conn.transaction():
            mapping_jobs.lock_inputs(conn)
            row = conn.execute("SELECT payload FROM ops.jobs WHERE id=%s AND lease_token=%s "
                "AND status='running' AND lease_until>now() FOR UPDATE", (job_id, token)).fetchone()
            if row is None:
                raise jobs.LostLease(job_id)
            target = row[0]
            if "rules_snapshot" not in target:
                # Saved Data Types rules first; `rules` (the --rules file, else built-in) when they cannot be read.
                saved, record = saved_rules.read(conn)
                snapshot = validate_config(rules if saved is None else saved)
                target.update(rules_snapshot=snapshot, rules_version=digest(snapshot), saved_rules=record,
                    analysis_at=(analysis_at or datetime.now(timezone.utc)).isoformat())
                conn.execute("UPDATE ops.jobs SET payload=%s WHERE id=%s", (Jsonb(target), job_id))
            if digest(target["rules_snapshot"]) != target["rules_version"]:
                raise ValueError("Pinned rule snapshot is inconsistent")
            # Expose a long-running classification without waiting for its result.
            # Coalescing still permits one mapping when classification finishes first.
            if target.get('target_type') == 'code_inventory':
                mapping_jobs.request(conn, parent_job_id=job_id)
        target_type = target.get('target_type')
        if target_type not in {'code_inventory', 'openapi_spec'}:
            raise ValueError('Unsupported classification target')
        read_inputs = read_bundle if target_type == 'code_inventory' else read_uploaded_spec
        parent_id = str(UUID(target["target_id"]))
        with conn.transaction():
            bundle = read_inputs(conn, parent_id)
        renew_after = 0

        def progress():
            nonlocal renew_after
            if monotonic() >= renew_after:
                if not jobs.heartbeat(conn, job_id, token, stage="classify"):
                    raise jobs.LostLease(job_id)
                renew_after = monotonic() + 30

        if target_type == 'code_inventory':
            report, snapshot = analyze(bundle, target['rules_snapshot'], target['analysis_at'], on_progress=progress)
            payload = _for_storage(bundle, report)
        else:
            report, snapshot, payload = analyze_uploaded_spec(bundle, target['rules_snapshot'],
                target['analysis_at'], on_progress=progress)
        progress()
        if "saved_rules" in target:
            # Which saved version the judgment used; rules_version stays the hash of the snapshot itself.
            report["saved_rules"] = target["saved_rules"]
        result = {}

        def publish(tx):
            mapping_jobs.lock_inputs(tx)
            if read_inputs(tx, parent_id, lock=True) != bundle:
                raise ValueError("Staged inputs changed during classification")
            identifier = save_result(tx, parent_id, report, snapshot, payload, target_type=target_type, job_id=job_id)
            adopted = tx.execute("SELECT analysis->'execution'->>'id' FROM staging.sensitive_result WHERE id=%s",
                                 (identifier,)).fetchone()[0] == job_id
            result.update(sensitive_result_id=identifier, adopted=adopted)
            if adopted:
                mapping_jobs.request(tx, parent_job_id=job_id)

        status = "failed" if report["status"] == "failed" else "done"
        with conn.transaction():
            if not jobs.finish(conn, job_id, token, status=status, write_result=publish):
                raise jobs.LostLease(job_id)
            conn.execute("UPDATE ops.jobs SET result_ref=%s,error=%s WHERE id=%s",
                         (result["sensitive_result_id"], None if result["adopted"] else "Older or failed judgment not adopted", job_id))
        return {"job_id": job_id, "status": status, "analysis_status": report["status"], **result}
    except jobs.LostLease:
        return {"job_id": job_id, "status": "lost_lease", "adopted": False}
    except Exception as error:
        # Keep source values and connection credentials out of persistent errors.
        with conn.transaction():
            mapping_jobs.lock_inputs(conn)
            detail = failure_detail(error)
            recorded = jobs.retry_or_fail(conn, job_id, token, detail,
                retryable=isinstance(error, (psycopg.OperationalError, psycopg.InterfaceError)))
            if recorded and conn.execute("SELECT status FROM ops.jobs WHERE id=%s", (job_id,)).fetchone()[0] == "failed":
                mapping_jobs.request(conn, parent_job_id=job_id)
        return {"job_id": job_id, "status": "error" if recorded else "lost_lease",
                "error_type": type(error).__name__, "adopted": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules", help="Fallback rule snapshot JSON when saved rules cannot be read; omitted: the 19 types")
    args = parser.parse_args(argv)
    rules = read_json(args.rules) if args.rules else {}
    with db.connect(autocommit=True) as conn:
        result = process_one(conn, rules=rules)
    print(json.dumps(result))
    return 1 if result and result["status"] not in {"done"} else 0


if __name__ == "__main__":
    raise SystemExit(main())
