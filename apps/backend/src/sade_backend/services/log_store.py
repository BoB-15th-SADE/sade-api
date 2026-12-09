"""Stored log rows on the Log Sources screens: CSV uploads that can be cancelled, deleting what one input stored, and
whether the log analysis is out of date (/api/logs/status, /api/v1/status).

Deleting is per input or per CSV upload only. There is no "delete everything": that would also remove the Kafka and
syslog rows of a correct setup. A CSV upload is the rows the CSV input stored between the clock read before sending
and after vector answered (`since`, `until`, ClickHouse DateTime64 text in UTC); uploads are sent one at a time
(api/logs.py), so two uploads never share that span.

Kept here too because docker-entrypoint-initdb.d migrations only run on an empty database
(db/postgres/migrations/202611092100_log_store.sql).
"""
import datetime as dt
import ipaddress
import re
import threading
import time
import urllib.error

from psycopg.rows import tuple_row

from sade_common import clickhouse

UPLOAD_TABLE = """CREATE TABLE IF NOT EXISTS ops.log_csv_upload (
    id bigserial PRIMARY KEY, file_name text NOT NULL DEFAULT '', profile text NOT NULL DEFAULT '',
    since text NOT NULL, until text NOT NULL, rows_in_file integer NOT NULL DEFAULT 0,
    rows_stored integer NOT NULL DEFAULT 0, time_mapped boolean NOT NULL DEFAULT true,
    deleted_at timestamptz, deleted_rows bigint, created_at timestamptz NOT NULL DEFAULT now())"""
DELETION_TABLE = """CREATE TABLE IF NOT EXISTS ops.log_deletion (
    id bigserial PRIMARY KEY, source text NOT NULL, upload_id bigint, rows bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now())"""
# 11-27 (202611271200_log_csv_upload_counts.sql): the other counts of each file. NULL on uploads stored before.
# 12-06 (202612061200_log_csv_upload_unconfirmed.sql): rows_unconfirmed.
UPLOAD_COUNTS = tuple(f"ALTER TABLE ops.log_csv_upload ADD COLUMN IF NOT EXISTS {name} integer"
                      for name in ("rows_already_sent", "rows_empty", "older_than_retention", "rows_unconfirmed"))
TABLES = (UPLOAD_TABLE, DELETION_TABLE, *UPLOAD_COUNTS)

SOURCES = ("csv", "syslog", "kafka")
# Rows stored before the log.source column have '' and came from the CSV upload (api/logs.py SOURCE_OF).
SOURCE_WHERE = {
    "csv": "`log.source` IN ('csv', '')",
    "syslog": "`log.source` = 'syslog'",
    "kafka": "`log.source` = 'kafka'",
}
UPLOAD_WHERE = ("`log.source` = 'csv' AND ingested_at >= {since:DateTime64(3)}"
                " AND ingested_at <= {until:DateTime64(3)}")
# A mutation: ClickHouse rewrites the parts that hold such rows. mutations_sync = 2 answers once it is done everywhere,
# so the next status and analysis no longer see them.
DELETE = "ALTER TABLE logs DELETE WHERE {where} SETTINGS mutations_sync = 2"
DELETE_TIMEOUT = 600
UPLOADS_SHOWN = 20
# Rows that can belong to no API: a received request with a path, but neither service.name nor host.name
# (log_analysis/run.py: the service is service.name, else host.name; an API needs one).
NO_SERVICE = ("`service.name` = '' AND `host.name` = '' AND `network.direction` != 'egress' AND `url.path` != ''")
# An empty service.name is worth investigating even when the analyzer falls back to host.name.
UNNAMED = "`service.name` = '' AND `network.direction` != 'egress' AND `url.path` != ''"
UNKNOWN_GROUP_LIMIT = 100
UNKNOWN_SQL = f"""SELECT if(`log.source` = '', 'csv', `log.source`) AS source,
    `host.name` AS host, if(`network.forwarded_ip` != '', `network.forwarded_ip`, `client.ip`) AS source_ip,
    if(extract(`url.path`, '^/([A-Za-z][A-Za-z0-9_-]{{0,23}})(?:/|$)') = '', '/{{segment}}',
       concat('/', extract(`url.path`, '^/([A-Za-z][A-Za-z0-9_-]{{0,23}})(?:/|$)'), '/…')) AS request_address,
    count() AS rows, topK(3)(`url.path`) AS paths
    FROM logs FINAL WHERE {UNNAMED}
    GROUP BY source, host, source_ip, request_address ORDER BY rows DESC LIMIT {UNKNOWN_GROUP_LIMIT + 1}"""


def _ip_network(value: str) -> str:
    """Show a network, never an individual client's address."""
    try:
        ip = ipaddress.ip_address(value)
        return str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False))
    except ValueError:
        return ""


def _path_pattern(value: str) -> str:
    """Show route shape without guessing whether a single variable segment is a person's name."""
    parts = value.split("/")[1:5]
    return "/" + "/".join(p if i % 2 == 0 and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,23}", p)
                           else "{segment}" for i, p in enumerate(parts) if p) + ("/…" if len(value.split("/")) > 5 else "")


def unnamed_service_summary(cfg) -> dict:
    """Bounded, metadata-only summary of received requests without service.name."""
    total = _count(UNNAMED, None, cfg)
    if not total:
        return {"total": 0, "groups": [], "truncated": False}
    rows = clickhouse.query(UNKNOWN_SQL, cfg=cfg)
    grouped: dict[tuple[str, str, str, str], dict] = {}
    for row in rows[:UNKNOWN_GROUP_LIMIT]:
        key = (row["source"], row["host"], _ip_network(row["source_ip"]), row["request_address"])
        item = grouped.setdefault(key, {"source": key[0], "host": key[1], "source_network": key[2],
                                        "request_address": key[3], "rows": 0, "example_paths": []})
        item["rows"] += int(row["rows"])
        for path in row["paths"]:
            pattern = _path_pattern(path)
            if pattern not in item["example_paths"] and len(item["example_paths"]) < 3:
                item["example_paths"].append(pattern)
    return {"total": total, "groups": sorted(grouped.values(), key=lambda g: -g["rows"]),
            "truncated": len(rows) > UNKNOWN_GROUP_LIMIT}


class StoreError(ValueError):
    pass


def tables(conn) -> None:
    for sql in TABLES:
        conn.execute(sql)


def ch_time(value: dt.datetime | None) -> str:
    """A PostgreSQL time as ClickHouse DateTime64(3) text in UTC (the epoch for None)."""
    if value is None:
        return "1970-01-01 00:00:00.000"
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:23]


# ── CSV uploads ──

def record_upload(conn, *, file_name: str, profile: str, since: str, until: str, rows_in_file: int, rows_stored: int,
                  time_mapped: bool, rows_already_sent: int | None = None, rows_empty: int | None = None,
                  older_than_retention: int | None = None, rows_unconfirmed: int | None = None) -> int | None:
    tables(conn)
    row = conn.execute(
        """INSERT INTO ops.log_csv_upload (file_name, profile, since, until, rows_in_file, rows_stored, time_mapped,
                                           rows_already_sent, rows_empty, older_than_retention, rows_unconfirmed)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
        (file_name[:256], profile, since, until, rows_in_file, rows_stored, time_mapped,
         rows_already_sent, rows_empty, older_than_retention, rows_unconfirmed)).fetchone()
    return int(row[0]) if row else None


SERVICES_SHOWN = 3
UPLOAD_SERVICES_SQL = (f"SELECT `service.name` AS name, count() AS rows FROM logs FINAL WHERE {UPLOAD_WHERE}"
                       f" GROUP BY name ORDER BY rows DESC, name LIMIT {SERVICES_SHOWN + 1}")


def uploads(conn, limit: int = UPLOADS_SHOWN, cfg=None) -> list[dict]:
    """The newest uploads, cancelled ones too. rows_already_sent, rows_empty, older_than_retention and
    rows_unconfirmed are None on uploads stored before they were kept. With cfg, `services` is the service.name
    values an upload still has stored, most rows first ('' when the lines had none): every file of one kind is
    often named access.log, and the name is what tells them apart. None when cancelled or ClickHouse cannot answer."""
    tables(conn)
    rows = conn.execute(
        """SELECT id, file_name, rows_in_file, rows_stored, time_mapped, created_at, deleted_at, deleted_rows,
                  rows_already_sent, rows_empty, older_than_retention, rows_unconfirmed, since, until
           FROM ops.log_csv_upload ORDER BY created_at DESC, id DESC LIMIT %s""", (limit,)).fetchall()
    return [{"id": i, "file_name": f, "rows_in_file": n, "rows_stored": s, "time_mapped": tm,
             "created_at": c.isoformat(), "deleted_at": d.isoformat() if d else None, "deleted_rows": dr,
             "rows_already_sent": already, "rows_empty": empty, "older_than_retention": older,
             "rows_unconfirmed": unconfirmed,
             "services": None if d or cfg is None else _upload_services(since, until, cfg)}
            for i, f, n, s, tm, c, d, dr, already, empty, older, unconfirmed, since, until in rows]


def _upload_services(since: str, until: str, cfg) -> list[dict] | None:
    try:
        found = clickhouse.query(UPLOAD_SERVICES_SQL, {"since": since, "until": until}, cfg=cfg)
    except (urllib.error.URLError, TimeoutError, ConnectionError):
        return None
    return [{"name": row["name"], "rows": int(row["rows"])} for row in found]


def upload_summary(conn) -> dict:
    """Uploads not cancelled, all of them (the list shows the newest UPLOADS_SHOWN): files and the rows they stored."""
    tables(conn)
    files, stored = conn.execute(
        "SELECT count(*), coalesce(sum(rows_stored), 0) FROM ops.log_csv_upload WHERE deleted_at IS NULL").fetchone()
    return {"files": int(files), "rows_stored": int(stored)}


def _count(where: str, params: dict | None, cfg) -> int:
    return int(clickhouse.query(f"SELECT count() AS n FROM logs FINAL WHERE {where}", params, cfg=cfg)[0]["n"])


def delete_upload(conn, upload_id: int, cfg) -> dict:
    """Delete the rows one CSV upload stored. A line another upload also sent can go with it once ClickHouse has merged
    the two copies into this one: send that file again to get it back."""
    tables(conn)
    row = conn.execute("SELECT since, until, deleted_at FROM ops.log_csv_upload WHERE id = %s", (upload_id,)).fetchone()
    if not row:
        raise StoreError("No such upload.")
    if row[2] is not None:
        raise StoreError("This upload was already cancelled.")
    params = {"since": row[0], "until": row[1]}
    rows = _count(UPLOAD_WHERE, params, cfg)
    clickhouse.execute(DELETE.format(where=UPLOAD_WHERE), params, timeout=DELETE_TIMEOUT, cfg=cfg)
    conn.execute("UPDATE ops.log_csv_upload SET deleted_at = now(), deleted_rows = %s WHERE id = %s", (rows, upload_id))
    conn.execute("INSERT INTO ops.log_deletion (source, upload_id, rows) VALUES ('csv', %s, %s)", (upload_id, rows))
    return {"upload_id": upload_id, "rows_deleted": rows}


def delete_source(conn, source: str, cfg) -> dict:
    """Delete every row one input stored. The connection itself stays: a live Kafka or syslog source keeps storing new
    messages, and Kafka messages already read are not read again."""
    if source not in SOURCES:
        raise StoreError("source must be csv, syslog or kafka")
    tables(conn)
    where = SOURCE_WHERE[source]
    rows = _count(where, None, cfg)
    clickhouse.execute(DELETE.format(where=where), None, timeout=DELETE_TIMEOUT, cfg=cfg)
    if source == "csv":
        conn.execute("UPDATE ops.log_csv_upload SET deleted_at = now(), deleted_rows = 0 WHERE deleted_at IS NULL")
    conn.execute("INSERT INTO ops.log_deletion (source, rows) VALUES (%s, %s)", (source, rows))
    return {"source": source, "rows_deleted": rows}


# ── Is the log analysis out of date? ──
# The analysis reads every stored row when it runs (Apply on the log screens, POST /api/logs/analyze). Rows stored
# after its newest run and deletions after it are not in the results yet. There is no automatic analysis: the
# screens show the numbers and a button.
FRESH_TTL = 10.0
_fresh_cache: dict[str, tuple[float, dict]] = {}
_fresh_lock = threading.Lock()
FRESH_SQL = (f"SELECT count() AS total, countIf(ingested_at > {{after:DateTime64(3)}}) AS since,"
             f" countIf({NO_SERVICE}) AS no_service FROM logs FINAL")


def _exists(cur, table: str) -> bool:
    row = cur.execute("SELECT to_regclass(%s) IS NOT NULL", (table,)).fetchone()
    return bool(row and row[0])


def freshness(conn, cfg) -> dict:
    """{"last_analysis_at", "rows_since_analysis", "deletions_since_analysis", "rows_deleted_since_analysis",
    "unknown_service_rows", "stored_rows", "out_of_date"}. The ClickHouse numbers are None when it does not answer."""
    last = None
    # Rows as tuples whatever the connection's row factory (/api/v1/status reads dicts).
    cur = conn.cursor(row_factory=tuple_row)
    if _exists(cur, "staging.log_inventory"):
        row = cur.execute("SELECT created_at FROM staging.log_inventory WHERE status = 'done'"
                           " ORDER BY created_at DESC, id DESC LIMIT 1").fetchone()
        last = row[0] if row else None
    deletions, deleted_rows = 0, 0
    if _exists(cur, "ops.log_deletion"):
        row = cur.execute("SELECT count(*), coalesce(sum(rows), 0) FROM ops.log_deletion"
                           " WHERE %(after)s::timestamptz IS NULL OR created_at > %(after)s::timestamptz",
                           {"after": last}).fetchone()
        if row:
            deletions, deleted_rows = int(row[0] or 0), int(row[1] or 0)
    after = ch_time(last)
    now = time.monotonic()
    with _fresh_lock:
        hit = _fresh_cache.get(after)
        counts = hit[1] if hit and now - hit[0] < FRESH_TTL else None
    if counts is None:
        try:
            r = clickhouse.query(FRESH_SQL, {"after": after}, cfg=cfg)[0]
            counts = {"total": int(r["total"]), "since": int(r["since"]), "no_service": int(r["no_service"])}
            with _fresh_lock:
                _fresh_cache.clear()
                _fresh_cache[after] = (now, counts)
        except (urllib.error.URLError, TimeoutError, ConnectionError, KeyError, IndexError, ValueError):
            counts = {"total": None, "since": None, "no_service": None}
    since = counts["since"]
    return {
        "last_analysis_at": last.isoformat() if last else None,
        "rows_since_analysis": since,
        "deletions_since_analysis": deletions,
        "rows_deleted_since_analysis": deleted_rows,
        "unknown_service_rows": counts["no_service"],
        "stored_rows": counts["total"],
        "out_of_date": bool(since) or (last is not None and deletions > 0),
    }


def forget_cache() -> None:
    """After a deletion or upload the next status reads ClickHouse again."""
    with _fresh_lock:
        _fresh_cache.clear()
