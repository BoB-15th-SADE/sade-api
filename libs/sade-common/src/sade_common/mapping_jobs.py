"""Main-view invalidation using the existing PostgreSQL jobs queue."""
from . import jobs

INPUT_LOCK = "sade.mapping.inputs"
REQUEST = ("mapping", {}, "mapping:main")


def lock_inputs(conn):
    conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (INPUT_LOCK,))


def request(conn, *, parent_job_id=None):
    # Only queued jobs coalesce. A running build never consumes a later request.
    return jobs.enqueue(conn, *REQUEST[:2], dedupe_key=REQUEST[2],
                        created_by="worker", parent_job_id=parent_job_id)


def selected_scans(conn):
    """One successful scan per source/repository/root scope: the latest one, whatever its branch.

    A repository's code is in the results once. Scanning another branch replaces the earlier
    branch instead of adding a second copy of the same services, which the mapper refuses
    ("Ambiguous service ownership"). A scan root still separates parts of one repository.
    """
    from psycopg.rows import tuple_row
    with conn.cursor(row_factory=tuple_row) as cur:
        cur.execute("SELECT c.id,c.source_ref,COALESCE(j.created_at,c.created_at) requested "
            "FROM staging.code_inventory c LEFT JOIN ops.jobs j ON j.id=c.job_id "
            "WHERE c.scan_status IN ('completed','partial') ORDER BY requested DESC,c.id DESC")
        rows = cur.fetchall()
    selected, seen = [], {}
    for identifier, source, requested in rows:
        scope = (source.get("source_id"), source.get("repo"), source.get("scan_root") or "")
        if not source.get("repo"):
            raise ValueError("Code input has no repository scope")
        if scope in seen:
            if seen[scope] == requested:
                raise ValueError("Ambiguous scan request order")
            continue
        seen[scope] = requested
        selected.append((scope, identifier, source))
    return sorted(selected, key=lambda x: tuple(str(v or '') for v in x[0]))
