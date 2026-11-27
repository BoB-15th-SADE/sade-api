"""Lease-safe PostgreSQL job operations shared by backend and workers."""

from collections.abc import Callable, Iterable
from typing import Any
from uuid import uuid4

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb


class LostLease(RuntimeError):
    pass


def enqueue(conn: psycopg.Connection, kind: str, payload: dict[str, Any], *,
            created_by: str, dedupe_key: str | None = None, parent_job_id: str | None = None) -> str:
    """Enqueue once per queued dedupe key. Caller controls the transaction."""
    for _ in range(2):
        row = conn.execute("""INSERT INTO ops.jobs(kind, payload, created_by, dedupe_key, parent_job_id)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT DO NOTHING RETURNING id""",
            (kind, Jsonb(payload), created_by, dedupe_key, parent_job_id)).fetchone()
        if row:
            return str(row[0])
        if dedupe_key is None:
            raise RuntimeError("Could not enqueue job")
        row = conn.execute(
            "SELECT id FROM ops.jobs WHERE status='queued' AND dedupe_key=%s", (dedupe_key,)
        ).fetchone()
        if row:
            return str(row[0])
    raise RuntimeError("Could not enqueue job after concurrent claim")


def claim(conn: psycopg.Connection, kinds: Iterable[str], worker_id: str,
          lease_seconds: int = 300, *, on_exhausted=None) -> dict[str, Any] | None:
    with conn.transaction():
        with conn.cursor(row_factory=dict_row) as cur:
            cur.execute("""SELECT * FROM ops.jobs WHERE kind = ANY(%s)
                AND ((status='queued' AND run_after <= now()) OR
                     (status='running' AND lease_until < now()))
                ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1""", (list(kinds),))
            job = cur.fetchone()
            if job is None:
                return None
            if job["attempts"] >= job["max_attempts"]:
                cur.execute("""UPDATE ops.jobs SET status='failed', error='maximum attempts exceeded',
                    finished_at=now(), lease_token=NULL, lease_until=NULL WHERE id=%s""", (job["id"],))
                if on_exhausted is not None:
                    on_exhausted(conn, job)
                return None
            token = uuid4()
            cur.execute("""UPDATE ops.jobs SET status='running', worker_id=%s, lease_token=%s,
                lease_until=now()+(%s * interval '1 second'), heartbeat_at=now(),
                attempts=attempts+1, started_at=COALESCE(started_at, now()), error=NULL
                WHERE id=%s RETURNING *""", (worker_id, token, lease_seconds, job["id"]))
            return cur.fetchone()


def heartbeat(conn: psycopg.Connection, job_id: str, token: str, *,
              stage: str | None = None, progress: int | None = None,
              lease_seconds: int = 300) -> bool:
    row = conn.execute("""UPDATE ops.jobs SET heartbeat_at=now(),
        lease_until=now()+(%s * interval '1 second'),
        stage=COALESCE(%s,stage), progress=COALESCE(%s,progress)
        WHERE id=%s AND lease_token=%s AND status='running' AND lease_until>now()
        RETURNING id""", (lease_seconds, stage, progress, job_id, token)).fetchone()
    return row is not None


def pin_commit(conn: psycopg.Connection, job_id: str, token: str, sha: str) -> str:
    """Pin once under a valid lease; concurrent replays keep the first SHA."""
    with conn.transaction():
        row = conn.execute("""SELECT payload FROM ops.jobs WHERE id=%s AND lease_token=%s
            AND status='running' AND lease_until>now() FOR UPDATE""", (job_id, token)).fetchone()
        if row is None:
            raise LostLease(job_id)
        payload = row[0]
        if payload.get("commit"):
            return payload["commit"]
        payload["commit"] = sha
        conn.execute("UPDATE ops.jobs SET payload=%s WHERE id=%s", (Jsonb(payload), job_id))
        return sha


def finish(conn: psycopg.Connection, job_id: str, token: str, *,
           status: str, result_ref: str | None = None, error: str | None = None,
           write_result: Callable[[psycopg.Connection], Any] | None = None,
           next_jobs: Iterable[tuple[str, dict[str, Any], str | None]] = ()) -> bool:
    if status not in {"done", "failed"}:
        raise ValueError("invalid final status")
    with conn.transaction():
        row = conn.execute("""SELECT id FROM ops.jobs WHERE id=%s AND lease_token=%s
            AND status='running' AND lease_until>now() FOR UPDATE""", (job_id, token)).fetchone()
        if row is None:
            return False
        if write_result is not None:
            write_result(conn)
        conn.execute("""UPDATE ops.jobs SET status=%s, result_ref=%s, error=%s,
            stage='finished', progress=100, finished_at=now(), lease_until=NULL
            WHERE id=%s""", (status, result_ref, error, job_id))
        if status == "done":
            for kind, payload, dedupe_key in next_jobs:
                enqueue(conn, kind, payload, created_by="worker", dedupe_key=dedupe_key,
                        parent_job_id=job_id)
        return True


def retry_or_fail(conn: psycopg.Connection, job_id: str, token: str, error: str,
                  *, retryable: bool = True, delay_seconds: int | None = None) -> bool:
    """Record an error; the queued dedupe winner supersedes this attempt."""
    with conn.transaction():
        row = conn.execute("""SELECT attempts,max_attempts,dedupe_key FROM ops.jobs
            WHERE id=%s AND lease_token=%s AND status='running' AND lease_until>now()
            FOR UPDATE""", (job_id, token)).fetchone()
        if row is None:
            return False
        attempts, max_attempts, dedupe_key = row
        if not retryable or attempts >= max_attempts:
            conn.execute("""UPDATE ops.jobs SET status='failed', error=%s,
                finished_at=now(), lease_until=NULL WHERE id=%s""", (error, job_id))
            return True
        if dedupe_key:
            winner = conn.execute("""SELECT id FROM ops.jobs WHERE status='queued' AND dedupe_key=%s
                FOR UPDATE""", (dedupe_key,)).fetchone()
            if winner:
                conn.execute("""UPDATE ops.jobs SET status='superseded', superseded_by=%s,
                    error=%s, finished_at=now(), lease_until=NULL WHERE id=%s""",
                    (winner[0], error, job_id))
                return True
        delay = delay_seconds if delay_seconds is not None else (30, 120, 600)[min(attempts - 1, 2)]
        delay = max(1, min(delay, 3600))
        try:
            # Nested transaction is a savepoint for a concurrent queued dedupe insert.
            with conn.transaction():
                conn.execute("""UPDATE ops.jobs SET status='queued', worker_id=NULL, lease_token=NULL,
                    lease_until=NULL, run_after=now()+(%s * interval '1 second'), error=%s
                    WHERE id=%s""", (delay, error, job_id))
        except psycopg.errors.UniqueViolation:
            winner = conn.execute("""SELECT id FROM ops.jobs WHERE status='queued' AND dedupe_key=%s
                FOR UPDATE""", (dedupe_key,)).fetchone()
            if winner is None:
                raise
            conn.execute("""UPDATE ops.jobs SET status='superseded', superseded_by=%s,
                error=%s, finished_at=now(), lease_until=NULL WHERE id=%s""",
                (winner[0], error, job_id))
        return True
