"""ops.settings: one row per version, the highest is current (api.md 3-2장)."""

import json
from typing import Any

import psycopg
from psycopg import errors

from sade_backend.services import recompute

_CURRENT = "SELECT version, payload, updated_at FROM ops.settings ORDER BY version DESC LIMIT 1"


class VersionConflict(Exception):
    """`base_version` is not the current version, or another change from the same base won."""

    def __init__(self, base_version: int, current: int | None) -> None:
        super().__init__(base_version, current)
        self.base_version = base_version
        self.current = current


def to_response(row: dict[str, Any]) -> dict[str, Any]:
    return {**row["payload"], "version": row["version"], "updated_at": row["updated_at"]}


def current_version(conn: psycopg.Connection) -> int | None:
    """Current version, or None when the table does not exist yet."""
    if not conn.execute("SELECT to_regclass('ops.settings') IS NOT NULL AS ok").fetchone()["ok"]:
        return None
    row = conn.execute("SELECT max(version) AS v FROM ops.settings").fetchone()
    return row["v"]


def current(conn: psycopg.Connection) -> dict[str, Any]:
    row = conn.execute(_CURRENT).fetchone()
    if row is None:
        # The migration inserts version 1; an empty table means the database was changed by hand.
        raise RuntimeError("ops.settings has no rows")
    return to_response(row)


def update(conn: psycopg.Connection, base_version: int, changes: dict[str, list[Any]]) -> dict[str, Any]:
    """Store a new version with `changes` replacing those fields and queue `mapping` (`job_id`, else None).
    Caller owns the transaction.

    Two requests with the same base both try to insert base + 1; the primary key lets one through and the
    other fails, which is reported as a conflict rather than an error.
    No `changes` stores nothing and asks for no mapping: the current settings come back as they are.
    """
    row = conn.execute(_CURRENT).fetchone()
    if row is None:
        raise RuntimeError("ops.settings has no rows")
    if row["version"] != base_version:
        raise VersionConflict(base_version, row["version"])
    if not changes:
        return {**to_response(row), "job_id": None}
    payload = {**row["payload"], **changes}
    # The mapping holds this lock and then locks ops.settings; taking it first keeps the order the same.
    recompute.lock_inputs(conn)
    try:
        with conn.transaction():
            new = conn.execute(
                "INSERT INTO ops.settings (version, payload) VALUES (%s, %s::jsonb)"
                " RETURNING version, payload, updated_at",
                (base_version + 1, json.dumps(payload)),
            ).fetchone()
    except errors.UniqueViolation:
        raise VersionConflict(base_version, None) from None
    # Same transaction as the new version: a saved change always has its mapping queued.
    return {**to_response(new), "job_id": recompute.request_mapping(conn)}
