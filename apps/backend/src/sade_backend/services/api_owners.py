"""Confirmed API owners, independent of immutable mapping run payloads."""

import psycopg
from sade_common.api_owners import automatic_assignment

from sade_backend.problems import ProblemException


def read(conn: psycopg.Connection, api_key: str) -> dict:
    row = conn.execute(
        "SELECT owners, source, version, updated_at FROM ops.api_owners WHERE api_key=%s", (api_key,)
    ).fetchone()
    return row or {"owners": [], "source": "none", "version": 0, "updated_at": None}


def update(conn: psycopg.Connection, api_key: str, *, run_id: str, base_version: int,
           mode: str, owners: list[str]) -> dict:
    # Mapper takes this lock before changing automatic owners or the latest run.
    conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("sade.result.run.latest",))
    latest = conn.execute(
        "SELECT i.run_id, i.payload FROM result.inventory i"
        " JOIN result.run r ON r.run_id=i.run_id"
        " WHERE i.api_key=%s AND r.is_latest AND r.status='done'",
        (api_key,),
    ).fetchone()
    if latest is None:
        raise ProblemException(404, "API is not in the latest completed run")
    if latest["run_id"] != run_id:
        raise ProblemException(409, "A newer analysis is available; refresh the API before changing its owner")
    if mode in ("automatic", "codeowners"):
        code = latest["payload"].get("sade.code") or {}
        assignment = automatic_assignment(code)
        if assignment is None:
            raise ProblemException(409, "This code scan has no automatic owner evidence")
        owners, mode = assignment

    current = read(conn, api_key)
    if current["version"] != base_version:
        raise ProblemException(409, "Owner assignment changed; refresh before saving")
    if base_version == 0:
        row = conn.execute(
            "INSERT INTO ops.api_owners (api_key,owners,source) VALUES (%s,%s,%s)"
            " ON CONFLICT (api_key) DO NOTHING RETURNING owners,source,version,updated_at",
            (api_key, owners, mode),
        ).fetchone()
    else:
        row = conn.execute(
            "UPDATE ops.api_owners SET owners=%s,source=%s,version=version+1,updated_at=now()"
            " WHERE api_key=%s AND version=%s RETURNING owners,source,version,updated_at",
            (owners, mode, api_key, base_version),
        ).fetchone()
    if row is None:
        raise ProblemException(409, "Owner assignment changed; refresh before saving")
    return row
