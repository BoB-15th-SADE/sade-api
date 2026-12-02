"""Jobs a saved change asks for, so results follow settings and Data Types rules.

- PATCH /settings: one `mapping` job (dedupe `mapping:main`).
- PUT /rules/sensitive: when the detection rules changed or the code_scan classification is pending, one
  `sensitive_classify` job per input the mapping reads: the latest successful code scan of
  each repository scope (sade_common.mapping_jobs.selected_scans) and the latest uploaded spec of each service
  (the same choice as analysis-worker mapping/staging.read_main). Each finished classification asks for `mapping`.
  Otherwise an impact-only save asks for `mapping` directly.

Only queued jobs coalesce (the dedupe keys are the ones code_scan and spec upload use), so saving again before the
workers start adds nothing, and a classification already running is followed by one more with the new rules.
"""

from typing import Any

import psycopg
from psycopg.rows import tuple_row

from sade_common import jobs, mapping_jobs

# analysis-worker mapping/staging.read_main reads these uploads
_UPLOADS = ("SELECT DISTINCT ON (service) id FROM staging.openapi_spec WHERE source='upload' AND status='scanned'"
            " AND (conversion_status IS NULL OR conversion_status='converted') ORDER BY service, created_at DESC, id DESC")
_LATEST_JOB = ("SELECT status, payload FROM ops.jobs WHERE kind='sensitive_classify' AND payload->>'target_type'=%s"
               " AND payload->>'target_id'=%s ORDER BY created_at DESC, id DESC LIMIT 1")


def _key(target_type: str, target_id: str) -> str:
    return f"sensitive_classify:{'code' if target_type == 'code_inventory' else 'spec'}:{target_id}"


def targets(conn: psycopg.Connection) -> list[tuple[str, str]]:
    """(target_type, target_id) of every input the next mapping reads. Ambiguous scan order leaves code out
    (the mapping itself fails on it)."""
    try:
        codes = [("code_inventory", str(identifier)) for _, identifier, _ in mapping_jobs.selected_scans(conn)]
    except ValueError:
        codes = []
    with conn.cursor(row_factory=tuple_row) as cur:
        uploads = [("openapi_spec", str(row[0])) for row in cur.execute(_UPLOADS).fetchall()]
    return codes + uploads


def lock_inputs(conn: psycopg.Connection) -> None:
    """The mapping input lock (held to the end of the caller's transaction)."""
    with conn.cursor(row_factory=tuple_row) as cur:
        mapping_jobs.lock_inputs(cur)


def request_mapping(conn: psycopg.Connection) -> str:
    """Queue `mapping` in the caller's transaction; returns the queued job's id (an existing one when coalesced)."""
    with conn.cursor(row_factory=tuple_row) as cur:
        mapping_jobs.lock_inputs(cur)
        kind, payload, key = mapping_jobs.REQUEST
        return jobs.enqueue(cur, kind, payload, created_by="backend", dedupe_key=key)


def request_classify(conn: psycopg.Connection) -> list[dict[str, str]]:
    """Queue `sensitive_classify` for every target in the caller's transaction: [{job_id, target_type, target_id}]."""
    out = []
    with conn.cursor(row_factory=tuple_row) as cur:
        mapping_jobs.lock_inputs(cur)
        for target_type, target_id in targets(conn):
            job_id = jobs.enqueue(cur, "sensitive_classify", {"target_type": target_type, "target_id": target_id},
                                  created_by="backend", dedupe_key=_key(target_type, target_id))
            out.append({"job_id": job_id, "target_type": target_type, "target_id": target_id})
    return out


def code_scan_applied(conn: psycopg.Connection, current: str) -> dict[str, Any]:
    """GET /rules/sensitive/applied row for code_scan, from the latest classification of each target.

    The worker records the saved rules it pinned in the job payload as `saved_rules: {version, current}` (current:
    sade_common.sensitive.effective version, the same hash the log engines report).
    - not_written: no code scan or uploaded spec to classify
    - not_connected: a finished latest classification has no `saved_rules` (a worker that reads only its --rules file)
    - pending: a target has no classification, one is queued, running or failed, or one used other rules than
      `current` (or the built-in rules because the saved ones could not be read)
    - synced: every latest classification is done with `current`
    `version` is the one rules version all done classifications used, else null.
    """
    latest = []
    with conn.cursor(row_factory=tuple_row) as cur:
        for target_type, target_id in targets(conn):
            row = cur.execute(_LATEST_JOB, (target_type, target_id)).fetchone()
            latest.append(row)
    if not latest:
        return {"engine": "code_scan", "state": "not_written", "version": None}
    done = [row[1] for row in latest if row is not None and row[0] == "done"]
    if any("saved_rules" not in payload for payload in done):
        return {"engine": "code_scan", "state": "not_connected", "version": None}
    # A worker that could not read the saved rules records current null and classifies with the built-in ones.
    used = {(payload["saved_rules"] or {}).get("current") for payload in done}
    version = next(iter(used)) if len(used) == 1 else None
    synced = len(done) == len(latest) and used == {current}
    return {"engine": "code_scan", "state": "synced" if synced else "pending", "version": version}
