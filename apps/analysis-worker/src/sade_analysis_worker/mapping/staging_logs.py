"""Log inputs from staging (step 3b-1): the newest finished log_inventory row and its log_flow row.

The pair is matched by `payload."sade.job_id"`. No finished log_inventory row means no logs (step 3e: the
mapper goes on with code and specs). A finished log_inventory row without exactly one finished log_flow row
with the same job id fails the run: the mapper does not mix logs of two analysis runs.
`result.run.inputs.log` is `{id, source_ref}` of the log_inventory row (postgres_tables.md 3장); the backend's
`/status` compares that id with the newest finished row.
"""

from dataclasses import dataclass

import psycopg

from .model import Json

LATEST_INVENTORY = (
    "SELECT id, source_ref, payload FROM staging.log_inventory WHERE status = 'done'"
    " ORDER BY created_at DESC, id DESC LIMIT 1"
)
FLOWS_OF_JOB = "SELECT id, payload FROM staging.log_flow WHERE status = 'done' AND payload->>'sade.job_id' = %s"


class LogInputError(RuntimeError):
    """The staging log rows cannot be read as one pair."""


@dataclass(frozen=True)
class StagingLogs:
    log_inventory: Json
    log_flow: Json
    used: Json  # result.run.inputs.log: {"id", "source_ref"}


def read_staging_logs(conn: psycopg.Connection) -> StagingLogs | None:
    """The newest finished pair, or None when no log analysis has finished."""
    with conn.transaction():
        inventory = conn.execute(LATEST_INVENTORY).fetchone()
        if inventory is None:
            return None
        inv_id, source_ref, inv_payload = inventory
        job_id = inv_payload.get("sade.job_id")
        if not job_id:
            raise LogInputError(f"staging.log_inventory {inv_id} has no sade.job_id")
        flows = conn.execute(FLOWS_OF_JOB, (job_id,)).fetchall()
    if len(flows) != 1:
        raise LogInputError(f"staging.log_flow has {len(flows)} done rows for {job_id}, expected 1")
    return StagingLogs(inv_payload, flows[0][1], {"id": str(inv_id), "source_ref": source_ref})
