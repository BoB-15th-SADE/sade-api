"""Log sources: CSV upload, syslog and Kafka connections, mapping, preview, analysis request and results."""
import asyncio
import datetime as dt
import errno
import json
import os
import re
import sqlite3
import threading
import time
import urllib.error
from pathlib import Path

import psycopg
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from psycopg.types.json import Jsonb
from starlette.concurrency import run_in_threadpool

from sade_common import clickhouse, db
from sade_common import settings as settings_module
from sade_backend.services import kafka_check, kafka_security, log_detection, log_mapping, stream_source, vector_client
from sade_backend.services import line_upload, log_store, service_name_rules, upload_stream
from sade_backend.models import LogUploadLimit, ServiceNameRules, UnnamedServiceSummary

router = APIRouter(prefix="/api/logs")
# Temporary log-only view until the Mapper results exist (api.md: /inputs/log/*). Mounted under /api/v1.
inputs = APIRouter(prefix="/inputs/log", tags=["inputs"])
internal = APIRouter(prefix="/internal")
SOURCE = "csv"
MAX_UPLOAD = int(os.environ.get("SADE_MAX_UPLOAD_BYTES", str(200 * 1024 * 1024)))
if not 0 < MAX_UPLOAD <= 100 * 1024**3:
    raise ValueError("SADE_MAX_UPLOAD_BYTES must be positive and at most 100 GiB.")
SINCE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(\.\d{1,3})?$")
PREVIEW_ROWS = 3
NOTIFY_CHANNEL = "sade_log_analysis"
SYSLOG_CERT_DIR = os.environ.get("SADE_SYSLOG_CERT_DIR", "/var/lib/sade/syslog-certs")


def error(status: int, message: str) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


async def json_body(request: Request):
    """The JSON body, only when sent as JSON. A browser can send a text/plain POST from any page without asking first,
    so reading such a body as JSON would let another site drive these endpoints (secrets saved here are reused)."""
    media = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media != "application/json" and not media.endswith("+json"):
        raise HTTPException(415, "Send the body as application/json.")
    return await request.json()


def saved_mapping(conn, source: str = SOURCE) -> tuple[dict | None, str | None]:
    row = conn.execute("SELECT mapping, updated_at FROM ops.log_mapping WHERE source = %s", (source,)).fetchone()
    return (row[0], row[1].isoformat()) if row else (None, None)


TTL_DAYS = re.compile(r"(?:INTERVAL (\d+) DAY|toIntervalDay\((\d+)\))")


def apply_retention() -> int | None:
    """Make the sade.logs TTL match SADE_LOG_RETENTION_DAYS. Returns the days in force, None without the table."""
    cfg = settings_module.load()
    rows = clickhouse.query("SELECT engine_full FROM system.tables WHERE database = {db:String} AND name = 'logs'",
                            {"db": cfg.clickhouse_db}, cfg=cfg)
    if not rows:
        return None
    m = TTL_DAYS.search(rows[0]["engine_full"])
    if m and int(m.group(1) or m.group(2)) == cfg.log_retention_days:
        return cfg.log_retention_days
    clickhouse.execute(f"ALTER TABLE logs MODIFY TTL toDateTime(`@timestamp`) + INTERVAL {int(cfg.log_retention_days)} DAY",
                       cfg=cfg)
    return cfg.log_retention_days


# A company can export several kinds of CSV (gateway, service, outbound calls). Each header shape keeps its own
# mapping; every uploaded row carries the ID of its shape, and one vector transform applies the right mapping.
# Kept here too because docker-entrypoint-initdb.d migrations only run on an empty database
# (db/postgres/migrations/202611081730_log_csv_profiles.sql).
CSV_TABLES = (
    """CREATE TABLE IF NOT EXISTS ops.log_csv_profile (
    profile text PRIMARY KEY, columns jsonb NOT NULL, mapping jsonb NOT NULL, file_name text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now())""",
)
# The CSV row ledger of 202611081730 is replaced by ClickHouse keeping one row per log line (content_hash,
# 202611091200_logs_dedupe.sql). It held only row hashes.
DROP_LEDGER = "DROP TABLE IF EXISTS ops.log_csv_row"
MAX_COLUMNS = 500


def csv_tables(conn) -> None:
    for sql in CSV_TABLES:
        conn.execute(sql)


def csv_profiles(conn) -> list[dict]:
    csv_tables(conn)
    rows = conn.execute("SELECT profile, columns, mapping, file_name, updated_at FROM ops.log_csv_profile"
                        " ORDER BY updated_at DESC").fetchall()
    return [{"profile": p, "columns": c, "mapping": m, "file_name": f, "updated_at": u.isoformat()} for p, c, m, f, u in rows]


def csv_rules(conn) -> dict:
    """Saved shapes each get their branch. Before any shape is saved, the older single mapping (or field names) is used."""
    profiles = {p["profile"]: p["mapping"] for p in csv_profiles(conn)}
    if not profiles:
        mapping, _ = saved_mapping(conn)
        profiles = mapping or log_mapping.identity()
    return profiles


def write_csv_transform(conn) -> str:
    """Write the CSV transform for the saved rules; returns its component ID (csv_<hash>_mapping)."""
    rules = csv_rules(conn)
    log_mapping.write_transform(rules, settings_module.load().vector_mapping_dir)
    return log_mapping.transform_id(rules)


SOURCE_TABLE = """CREATE TABLE IF NOT EXISTS ops.log_source (
    source text PRIMARY KEY, config jsonb NOT NULL, state text NOT NULL CHECK (state IN ('preview', 'live')),
    updated_at timestamptz NOT NULL DEFAULT now())"""
LOG_SOURCE_COLUMN = ("ALTER TABLE logs ADD COLUMN IF NOT EXISTS `log.source` LowCardinality(String) DEFAULT ''"
                     " AFTER `http.response.body.content`")
QUERY_NAMES_COLUMN = "ALTER TABLE logs ADD COLUMN IF NOT EXISTS `url.query.names` Array(String) DEFAULT [] AFTER `url.path`"
SERVICE_NAME_FUNCTION = ("CREATE FUNCTION IF NOT EXISTS sade_resolved_service AS (service, host, ip, path, direction) "
                         "-> if(service != '', service, host)")
# Columns of the later ClickHouse migrations an existing sade.logs may lack (docker-entrypoint-initdb.d runs them only on
# an empty volume). log_analysis reads `sade.detections` and fails without it; /calls pages by `event_id`.
#   202611081600_logs_detections.sql, 202611081300_logs_event_id.sql
DETECTIONS_COLUMN = ("ALTER TABLE logs ADD COLUMN IF NOT EXISTS `sade.detections` Array(String) DEFAULT []"
                     " AFTER `http.response.body.content`")
EVENT_ID_COLUMN = "ALTER TABLE logs ADD COLUMN IF NOT EXISTS `event_id` UUID DEFAULT generateUUIDv4() AFTER `ingested_at`"
# Value-free priority evidence per log line (202611151100_log_priority_evidence.sql). Log analysis selects it, so an
# install from before it failed every log analysis until the column existed. Empty means no evidence, never "no".
PRIORITY_EVIDENCE_COLUMN = "ALTER TABLE logs ADD COLUMN IF NOT EXISTS `sade.priority_evidence` String DEFAULT ''"
ACCESS_EVENT_COLUMN = "ALTER TABLE logs ADD COLUMN IF NOT EXISTS `sade.access_event` String DEFAULT ''"
# 202612011200_log_auth_observation.sql: whether an uploaded line's request carried credentials ("credential", "none").
AUTH_COLUMN = "ALTER TABLE logs ADD COLUMN IF NOT EXISTS `sade.auth` LowCardinality(String) DEFAULT ''"
ROUTE_EVIDENCE_COLUMNS = (
    "ALTER TABLE logs ADD COLUMN IF NOT EXISTS `http.route` String DEFAULT ''",
    "ALTER TABLE logs ADD COLUMN IF NOT EXISTS `service.version` String DEFAULT ''",
    "ALTER TABLE logs ADD COLUMN IF NOT EXISTS `deployment.environment.name` LowCardinality(String) DEFAULT ''",
)
# Log analysis helper tables (202611091800_log_analysis_tables.sql): path_counts reads them, possibly before the first
# log analysis after an upgrade has made them.
ANALYSIS_TABLES = (
    "CREATE TABLE IF NOT EXISTS log_fronts (f_trace String, f_span String, f_front String, f_back String)"
    " ENGINE = MergeTree ORDER BY tuple()",
    "CREATE TABLE IF NOT EXISTS log_ip_names (ip String, svc String) ENGINE = MergeTree ORDER BY tuple()",
)
# Gives the rows already stored a fixed ID. Run only right after the column is added: run again it would give every
# row a new ID.
EVENT_ID_FILL = "ALTER TABLE logs MATERIALIZE COLUMN `event_id`"


DEDUPE_COLUMNS = (
    "ALTER TABLE logs ADD COLUMN IF NOT EXISTS `content_hash` String DEFAULT '' AFTER `log.source`",
    "ALTER TABLE logs ADD COLUMN IF NOT EXISTS `keep_rank` UInt64"
    " DEFAULT toUInt64(4102444800000 - toUnixTimestamp64Milli(ingested_at))",
)
# Names used while an existing MergeTree sade.logs is converted. Each step is checked again at the next start, so a
# start stopped half way finishes the conversion without losing rows.
NEW_LOGS, OLD_LOGS, BACKUP_LOGS = "logs_dedupe", "logs_before_dedupe", "logs_mergetree_backup"


def _engine(name: str, cfg) -> str | None:
    rows = clickhouse.query("SELECT engine FROM system.tables WHERE database = {db:String} AND name = {name:String}",
                            {"db": cfg.clickhouse_db, "name": name}, cfg=cfg)
    return rows[0]["engine"] if rows else None


def _columns(name: str, cfg) -> list[str]:
    """Column names of a table in table order ([] without the table)."""
    rows = clickhouse.query("SELECT name FROM system.columns WHERE database = {db:String} AND table = {name:String}"
                            " ORDER BY position", {"db": cfg.clickhouse_db, "name": name}, cfg=cfg)
    return [r["name"] for r in rows]


def _quoted(columns: list[str]) -> str:
    return ", ".join("`" + c.replace("`", "``") + "`" for c in columns)


def apply_columns(cfg) -> None:
    """Add the columns of the later migrations to an existing sade.logs, before apply_dedupe copies its structure."""
    had = set(_columns("logs", cfg))
    clickhouse.execute(LOG_SOURCE_COLUMN, cfg=cfg)
    clickhouse.execute(QUERY_NAMES_COLUMN, cfg=cfg)
    clickhouse.execute(DETECTIONS_COLUMN, cfg=cfg)
    clickhouse.execute(EVENT_ID_COLUMN, cfg=cfg)
    clickhouse.execute(PRIORITY_EVIDENCE_COLUMN, cfg=cfg)
    clickhouse.execute(ACCESS_EVENT_COLUMN, cfg=cfg)
    clickhouse.execute(AUTH_COLUMN, cfg=cfg)
    for sql in ROUTE_EVIDENCE_COLUMNS:
        clickhouse.execute(sql, cfg=cfg)
    if "event_id" not in had:
        clickhouse.execute(EVENT_ID_FILL, cfg=cfg, timeout=600)
    for sql in ANALYSIS_TABLES:
        clickhouse.execute(sql, cfg=cfg)
    clickhouse.execute(SERVICE_NAME_FUNCTION, cfg=cfg)


def apply_dedupe(cfg) -> None:
    """Make sade.logs the ReplacingMergeTree of 202611091200_logs_dedupe.sql on an install made before it.
    1. Swap in an empty ReplacingMergeTree table (EXCHANGE is atomic, vector keeps writing to `logs`).
    2. Copy the old rows. They have no content_hash; each gets one from its own columns, so old rows stay as they were
       (none merged with another) and copying again after a stop adds nothing.
    3. Keep the old table as logs_mergetree_backup. Its TTL empties it within the retention; drop it any time."""
    if _engine("logs", cfg) == "MergeTree":
        for sql in DEDUPE_COLUMNS:
            clickhouse.execute(sql, cfg=cfg)
        clickhouse.execute(
            f"CREATE TABLE IF NOT EXISTS {NEW_LOGS} AS logs ENGINE = ReplacingMergeTree(keep_rank)"
            " PARTITION BY toYYYYMM(`@timestamp`) ORDER BY (`service.name`, `@timestamp`, `content_hash`)"
            f" TTL toDateTime(`@timestamp`) + INTERVAL {int(cfg.log_retention_days)} DAY", cfg=cfg)
        clickhouse.execute(f"EXCHANGE TABLES logs AND {NEW_LOGS}", cfg=cfg)
    if _engine(NEW_LOGS, cfg) == "MergeTree":
        clickhouse.execute(f"RENAME TABLE {NEW_LOGS} TO {OLD_LOGS}", cfg=cfg)
    if _engine(OLD_LOGS, cfg):
        # Named columns: a conversion stopped half way by an earlier version can leave the old table with fewer
        # columns than `logs` (apply_columns adds them to `logs` only). The missing ones take their defaults.
        old = _quoted(_columns(OLD_LOGS, cfg))
        clickhouse.execute(
            f"INSERT INTO logs ({old}) SELECT * REPLACE (if(content_hash = '', concat('old-', lower(hex(sipHash128(*)))),"
            f" content_hash) AS content_hash) FROM {OLD_LOGS}", cfg=cfg, timeout=600)
        clickhouse.execute(f"RENAME TABLE {OLD_LOGS} TO {BACKUP_LOGS}", cfg=cfg)


def apply_schema() -> None:
    """Bring an existing install up to the ingest migrations (docker-entrypoint-initdb.d runs them only on an empty
    volume): sade.logs `log.source` (202611071557), `event_id` (202611081300), `sade.detections` (202611081600),
    `sade.priority_evidence` (202611151100) and one row per log line (202611091200), and the ops tables of 202611061831, 202611081500, 202611081730. Running it at
    every start changes nothing once applied."""
    cfg = settings_module.load()
    if _engine("logs", cfg):
        apply_columns(cfg)
        apply_dedupe(cfg)
    with db.connect() as conn:
        for sql in (SOURCE_TABLE, READ_TABLE, *CSV_TABLES, DROP_LEDGER, *log_store.TABLES,
                    service_name_rules.TABLE):
            conn.execute(sql)


def apply_saved_mapping() -> None:
    """At startup vector needs a CSV transform (csv_<hash>_mapping). Use the saved rules, or the identity mapping."""
    try:
        with db.connect() as conn:
            write_csv_transform(conn)
            return
    except (psycopg.Error, RuntimeError):
        pass
    log_mapping.write_transform(log_mapping.identity(), settings_module.load().vector_mapping_dir)


def lines_mapping(conn) -> dict:
    """The saved mapping of uploaded lines, or the suggested keys before one is saved."""
    mapping, _ = saved_mapping(conn, log_mapping.LINES)
    return mapping or log_mapping.lines_default_mapping()


def apply_saved_lines() -> str:
    """At startup vector needs a transform reading sources/lines_upload. Use the saved mapping, or the suggested keys."""
    try:
        with db.connect() as conn:
            mapping = lines_mapping(conn)
    except (psycopg.Error, RuntimeError):
        mapping = log_mapping.lines_default_mapping()
    return log_mapping.write_lines_transform(mapping, settings_module.load().vector_mapping_dir, log_detection.saved_rules())


def clean_columns(value) -> list[str]:
    if not isinstance(value, list) or not value or len(value) > MAX_COLUMNS:
        raise log_mapping.MappingError(f"columns must be a list of 1 to {MAX_COLUMNS} names")
    return [log_mapping._text(c, "column name") for c in value]


@router.get("/fields")
def fields():
    return {"fields": log_mapping.FIELDS}


@router.get("/mapping")
def get_mapping():
    """`mapping` is the last saved one (Log Sources shows it); `profiles` has one mapping per CSV header shape."""
    with db.connect() as conn:
        mapping, updated = saved_mapping(conn)
        profiles = csv_profiles(conn)
    return {"mapping": mapping, "updated_at": updated, "profiles": profiles}


@router.put("/mapping")
async def put_mapping(request: Request):
    """Save the mapping of one CSV header shape (`columns`). Without `columns`: the older single mapping."""
    body = (await json_body(request)) or {}
    try:
        mapping = log_mapping.validate(body.get("mapping"))
        columns = clean_columns(body["columns"]) if body.get("columns") is not None else None
    except log_mapping.MappingError as exc:
        return error(400, str(exc))
    file_name = str(body.get("file_name") or "")[:256]
    profile, changed = None, True
    with db.connect() as conn:
        if columns is not None:
            csv_tables(conn)
            profile = log_mapping.profile_id(columns)
            old = conn.execute("SELECT mapping FROM ops.log_csv_profile WHERE profile = %s", (profile,)).fetchone()
            changed = old is None or old[0] != mapping
            conn.execute(
                """INSERT INTO ops.log_csv_profile (profile, columns, mapping, file_name, updated_at) VALUES (%s, %s, %s, %s, now())
                   ON CONFLICT (profile) DO UPDATE SET columns = EXCLUDED.columns, mapping = EXCLUDED.mapping,
                     file_name = EXCLUDED.file_name, updated_at = now()""",
                (profile, Jsonb(columns), Jsonb(mapping), file_name))
        row = conn.execute(
            """INSERT INTO ops.log_mapping (source, mapping, updated_at) VALUES (%s, %s, now())
               ON CONFLICT (source) DO UPDATE SET mapping = EXCLUDED.mapping, updated_at = now()
               RETURNING updated_at""",
            (SOURCE, Jsonb(mapping)),
        ).fetchone()
        write_csv_transform(conn)
    # changed: vector has to reload the transform before rows of this shape are sent.
    return {"mapping": mapping, "updated_at": row[0].isoformat(), "profile": profile, "changed": changed}


# ── Syslog and Kafka: connect → a few parsed messages → mapping → live ──

def saved_source(conn, source: str) -> dict | None:
    row = conn.execute("SELECT config, state, updated_at FROM ops.log_source WHERE source = %s", (source,)).fetchone()
    return {"config": row[0], "state": row[1], "updated_at": row[2].isoformat()} if row else None


# ── Is a live source really collecting? (Log Sources shows "Check needed" instead of "Collecting") ──
# Kafka: the live group's lag, read at most every HEALTH_TTL seconds (the screen polls every 10 s). Messages waiting
# while nothing was stored for KAFKA_STUCK, or Kafka not answering, need a look. No waiting message is fine however
# long ago the last row was stored. Syslog has no backlog to read: nothing stored for SYSLOG_QUIET is worth a look.
HEALTH_TTL = 30
KAFKA_STUCK = 5 * 60
SYSLOG_QUIET = 60 * 60
_health_cache: dict[str, tuple[float, str, dict]] = {}
_health_lock = threading.Lock()


def _epoch(iso: str | None) -> float | None:
    return dt.datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() if iso else None


def _kafka_lag(conf: dict) -> dict:
    """{"lag": int | None} or {"error": text}, cached per connection settings."""
    key = json.dumps(conf, sort_keys=True)
    now = time.time()
    with _health_lock:
        hit = _health_cache.get("kafka")
        if hit and hit[1] == key and now - hit[0] < HEALTH_TTL:
            return hit[2]
    try:
        value = {"lag": kafka_check.lag(conf)}
    except kafka_check.KafkaException as exc:
        value = {"error": kafka_check._explain(exc)}
    except Exception as exc:  # noqa: BLE001 - a broken check must not break /status
        value = {"error": exc.__class__.__name__}
    with _health_lock:
        _health_cache["kafka"] = (now, key, value)
    return value


def stream_health(source: str, config: dict, state: str, updated_at: str, last_stored: str | None, vector_ok: bool,
                  now: float | None = None, kafka_lag=None) -> dict:
    """{"status": "waiting" | "ok" | "check", "reason", "lag", "quiet_minutes", "error"}. The screen words `reason`:
    vector_down, kafka_error (with `error`), kafka_stuck (`lag` waiting for `quiet_minutes`), syslog_quiet.
    kafka_lag: for tests."""
    out = {"status": "ok", "reason": None, "lag": None, "quiet_minutes": None, "error": None}
    if state != "live":
        return {**out, "status": "waiting"}
    if not vector_ok:
        return {**out, "status": "check", "reason": "vector_down"}
    now = time.time() if now is None else now
    # The last stored row, or when the source went live if nothing came since.
    since = max(t for t in (_epoch(last_stored), _epoch(updated_at), 0.0) if t is not None)
    out["quiet_minutes"] = int(max(0.0, now - since) // 60)
    if source == "kafka":
        found = (kafka_lag or _kafka_lag)(config)
        if found.get("error"):
            return {**out, "status": "check", "reason": "kafka_error", "error": found["error"]}
        out["lag"] = found.get("lag")
        if out["lag"] and now - since >= KAFKA_STUCK:
            return {**out, "status": "check", "reason": "kafka_stuck"}
        return out
    if now - since >= SYSLOG_QUIET:
        return {**out, "status": "check", "reason": "syslog_quiet"}
    return out


def stream_counts(source: str, config: dict, counts: dict) -> dict | None:
    """What vector did with this source's messages since it loaded the mapping (vector_client.event_counts):
    {"received", "stored", "dropped": {reason: n}}. stored = passed on to storage minus rows normalize dropped
    (too_old); ClickHouse can still merge a line it already has. None before the mapping runs."""
    mapping = counts.get(f"{source}_mapping")
    if mapping is None:
        return None
    routes = (counts.get(f"{source}_dropped") or {}).get("outputs", {})
    too_old = sum((counts.get(f"{source}_too_old") or {}).get("outputs", {}).values())
    dropped = {r: routes.get(r, 0) for r in stream_source.dropped_reasons(source, config)}
    if "not_allowed" in routes:
        dropped["not_allowed"] = routes["not_allowed"]
    dropped["too_old"] = too_old
    passed = mapping["outputs"].get("_default", 0)
    return {"received": mapping["received"] + dropped.get("not_allowed", 0), "stored": max(0, passed - too_old),
            "dropped": dropped}


def _event_counts(vector_ok: bool) -> dict:
    if not vector_ok:
        return {}
    try:
        urls = vector_client.stream_urls(settings_module.load().vector_api_url)
        members = [vector_client.event_counts(url) for url in urls]
    except vector_client.VectorUnavailable:
        return {}
    if len(members) == 1:
        return members[0]
    # A reload may reach one collector first. Never show a partial total for that source.
    totals = {}
    for source in stream_source.SOURCES:
        if any(f"{source}_mapping" not in member for member in members):
            continue
        for name in (f"{source}_mapping", f"{source}_dropped", f"{source}_too_old"):
            total = totals[name] = {"received": 0, "outputs": {}}
            for member in members:
                counters = member.get(name, {})
                total["received"] += counters.get("received", 0)
                for output, count in counters.get("outputs", {}).items():
                    total["outputs"][output] = total["outputs"].get(output, 0) + count
    return totals


def stream_states(sources: dict | None = None, vector_ok: bool = True) -> dict:
    """sources: status()["clickhouse"]["sources"] (last stored row per input)."""
    with db.connect() as conn:
        rows = conn.execute("SELECT source, config, state, updated_at FROM ops.log_source").fetchall()
    out = {}
    counts = _event_counts(vector_ok) if any(state == "live" for _, _, state, _ in rows) else {}
    for source, config, state, updated in rows:
        _, last = stream_source.samples(source)
        last_stored = ((sources or {}).get(source) or {}).get("last_ingested_at")
        out[source] = {"state": state, "updated_at": updated.isoformat(), "last_sample_at": last,
                       "health": stream_health(source, config, state, updated.isoformat(), last_stored, vector_ok),
                       "counts": stream_counts(source, config, counts) if state == "live" else None}
    return out


# Kept here too because docker-entrypoint-initdb.d migrations only run on an empty database.
READ_TABLE = """CREATE TABLE IF NOT EXISTS ops.log_source_read (
    source text NOT NULL, group_id text NOT NULL, bootstrap_servers jsonb NOT NULL,
    period_from bigint, period_until bigint, started jsonb NOT NULL DEFAULT '{}', committed jsonb,
    updated_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (source, group_id))"""


def read_before(conn, conf: dict) -> list[dict]:
    """Kafka groups of the same brokers that stored rows before, other than the group this connection reads with."""
    conn.execute(READ_TABLE)
    rows = conn.execute(
        """SELECT group_id, period_from, period_until, started, committed FROM ops.log_source_read
           WHERE source = 'kafka' AND bootstrap_servers = %s AND group_id <> %s""",
        (Jsonb(conf["bootstrap_servers"]), stream_source.live_group(conf))).fetchall()
    return [{"group": g, "from": f, "until": u, "started": s or {}, "committed": c} for g, f, u, s, c in rows]


def record_kafka_reads(conf: dict) -> list[dict]:
    """Before a Kafka group goes live: note where the groups that stopped had got to, and where this one starts."""
    servers, group = conf["bootstrap_servers"], stream_source.live_group(conf)
    with db.connect() as conn:
        for entry in read_before(conn, conf):
            if entry["committed"] is None:
                conn.execute("UPDATE ops.log_source_read SET committed = %s, updated_at = now() WHERE source = 'kafka' AND group_id = %s",
                             (Jsonb(kafka_check.committed(conf, entry["group"])), entry["group"]))
        row = conn.execute("SELECT started FROM ops.log_source_read WHERE source = 'kafka' AND group_id = %s", (group,)).fetchone()
        started = dict(row[0]) if row else {}
        new_topics = [t for t in conf["topics"] if t not in started]
        # "earliest" starts at the oldest kept message (offset 0 is a safe floor); "latest" at the current end.
        if new_topics and conf["auto_offset_reset"] == "latest" and not kafka_check.committed(conf, group):
            started.update(kafka_check.ends(conf, new_topics))
        start, end = stream_source.period_window(conf)
        conn.execute(
            """INSERT INTO ops.log_source_read (source, group_id, bootstrap_servers, period_from, period_until, started, committed)
               VALUES ('kafka', %s, %s, %s, %s, %s, NULL)
               ON CONFLICT (source, group_id) DO UPDATE SET bootstrap_servers = EXCLUDED.bootstrap_servers,
                 period_from = EXCLUDED.period_from, period_until = EXCLUDED.period_until, started = EXCLUDED.started,
                 committed = NULL, updated_at = now()""",
            (group, Jsonb(servers), start, end, Jsonb(started)))
        return read_before(conn, conf)


def apply_saved_sources() -> None:
    """Write every saved syslog/Kafka connection's files again: at start, and after Data Types rules are saved (the
    mapping transform carries them as sade.detections VRL; vector reloads the changed file)."""
    directory = settings_module.load().vector_mapping_dir
    rules = log_detection.saved_rules()
    with db.connect() as conn:
        for source in stream_source.SOURCES:
            saved = saved_source(conn, source)
            if saved:
                mapping, _ = saved_mapping(conn, source)
                before = read_before(conn, saved["config"]) if source == "kafka" and saved["state"] == "live" else None
                stream_source.write_files(source, saved["config"], saved["state"], mapping, directory, before, rules)
            else:
                # A replica's volume can predate a disconnect made in single-collector mode.
                stream_source.remove_files(source, directory)


def stream_rules_versions() -> dict[str, str | None]:
    """Report a ruleset version only if it is present on every configured collector."""
    directories = stream_source.mapping_directories(settings_module.load().vector_mapping_dir)
    out: dict[str, str | None] = {}
    for source in stream_source.SOURCES:
        try:
            versions = {
                log_detection.applied_version((directory / log_mapping.STREAM_TRANSFORMS[source]).read_text(encoding="utf-8"))
                for directory in directories
            }
            out[source] = versions.pop() if len(versions) == 1 else None
        except OSError:
            out[source] = None
    return out


def unknown(source: str):
    return None if source in stream_source.SOURCES else error(404, f"unknown source {source}")


@router.get("/stream/syslog/certificate")
def syslog_certificate():
    path = Path(SYSLOG_CERT_DIR) / "server.crt"
    if not path.is_file():
        return error(404, "The syslog certificate has not been created yet.")
    return Response(path.read_bytes(), media_type="application/x-pem-file",
                    headers={"Content-Disposition": 'attachment; filename="sade-syslog.crt"'})


@router.get("/stream/{source}")
def get_stream(source: str):
    if (bad := unknown(source)):
        return bad
    with db.connect() as conn:
        saved = saved_source(conn, source)
        mapping, mapping_updated = saved_mapping(conn, source)
    items, last = stream_source.samples(source)
    live = bool(saved) and saved["state"] == "live"
    counts = stream_counts(source, saved["config"], _event_counts(vector_client.streams_healthy(
        settings_module.load().vector_api_url))) if live else None
    return {"source": source, "connection": saved, "samples": items, "last_sample_at": last,
            "mapping": mapping, "mapping_updated_at": mapping_updated,
            "default_mapping": log_mapping.default_stream_mapping(),
            # messages that were not stored: counts since vector loaded the mapping, and the last few examples
            "counts": counts, "dropped": stream_source.dropped_samples(source),
            "default_timezone": stream_source.DEFAULT_TIMEZONE,
            **({"listen": {"host": os.environ.get("SADE_SYSLOG_HOST", "localhost"),
                           "port": int(os.environ.get("SADE_SYSLOG_PORT", stream_source.SYSLOG_PORT)),
                           # plaintext ports as compose publishes them (127.0.0.1 = this server only)
                           "plain_bind": os.environ.get("SADE_SYSLOG_PLAIN_BIND", "127.0.0.1"),
                           "plain_port": int(os.environ.get("SADE_SYSLOG_PLAIN_PORT", stream_source.SYSLOG_PLAIN_PORT))}}
               if source == "syslog" else {})}


def kafka_request(body, need_topics: bool = True) -> tuple[dict, dict, set, dict]:
    """Settings, new secrets, secrets to clear and the secrets the check uses (saved ones unless replaced or cleared).
    Raises SourceError or SecurityError; neither message holds a secret value."""
    conf = stream_source.validate("kafka", body, need_topics=need_topics)
    new, clear = kafka_security.incoming(body if isinstance(body, dict) else {})
    with db.connect() as conn:
        saved = saved_source(conn, "kafka")
    # Saved secrets go only to the brokers they were saved for; a new address needs them entered again.
    reuse = kafka_security.same_target(saved["config"] if saved else None, conf)
    secrets = kafka_security.effective(conf, new, clear, reuse_saved=reuse)
    kafka_security.require(conf, secrets)
    return conf, new, clear, secrets


@router.post("/stream/kafka/test")
async def test_kafka(request: Request):
    """Read-only check: brokers, Kafka answer, topics to choose from, message counts, period. See kafka_check.
    Secrets sent here are used for this check only; they are saved with the connection."""
    try:
        conf, _, _, secrets = kafka_request(await json_body(request), need_topics=False)
    except (stream_source.SourceError, kafka_security.SecurityError) as exc:
        return error(400, str(exc))
    return await run_in_threadpool(kafka_check.check, conf, settings_module.load().log_retention_days, secrets)


@router.put("/stream/{source}/connection")
async def put_connection(source: str, request: Request):
    if (bad := unknown(source)):
        return bad
    body = await json_body(request)
    new: dict = {}
    try:
        if source == "kafka":
            conf, new, clear, secrets = kafka_request(body)
        else:
            conf = stream_source.validate(source, body)
    except (stream_source.SourceError, kafka_security.SecurityError) as exc:
        return error(400, str(exc))
    checked = None
    if source == "kafka":
        # Vector would retry a wrong address or topic forever without saying so; refuse it here instead.
        checked = await run_in_threadpool(kafka_check.check, conf, settings_module.load().log_retention_days, secrets)
        if not checked["ok"]:
            return error(400, " ".join(checked["problems"]) or "The Kafka check did not pass.")
        # Only after the check passed: the files vector reads, and in the config only which ones are set.
        flags = kafka_security.save(conf, new, clear)
        if flags:
            conf["secrets"] = flags
    with db.connect() as conn:
        saved = saved_source(conn, source)
        # Saving the same settings again keeps a live source storing; new settings (a new secret too) wait for the
        # mapping again.
        if saved and saved["state"] == "live" and saved["config"] == conf and not new:
            stream_source.clear_samples(source)
            return {"connection": saved, "brokers": checked["brokers"] if checked else None, "check": checked}
        row = conn.execute(
            """INSERT INTO ops.log_source (source, config, state, updated_at) VALUES (%s, %s, 'preview', now())
               ON CONFLICT (source) DO UPDATE SET config = EXCLUDED.config, state = 'preview', updated_at = now()
               RETURNING updated_at""",
            (source, Jsonb(conf)),
        ).fetchone()
    stream_source.clear_samples(source)
    stream_source.write_files(source, conf, "preview", None, settings_module.load().vector_mapping_dir)
    return {"connection": {"config": conf, "state": "preview", "updated_at": row[0].isoformat()},
            "brokers": checked["brokers"] if checked else None, "check": checked}


@router.delete("/stream/{source}/connection")
def delete_connection(source: str):
    if (bad := unknown(source)):
        return bad
    stream_source.remove_files(source, settings_module.load().vector_mapping_dir)
    if source == "kafka":
        kafka_security.remove_all()
    with db.connect() as conn:
        conn.execute("DELETE FROM ops.log_source WHERE source = %s", (source,))
    stream_source.clear_samples(source)
    _health_cache.pop(source, None)
    return {"source": source, "connection": None}


@router.put("/stream/{source}/mapping")
async def put_stream_mapping(source: str, request: Request):
    """Saving the mapping makes the source live: rows go through normalize and mask into ClickHouse from now on."""
    if (bad := unknown(source)):
        return bad
    body = await json_body(request)
    try:
        mapping = log_mapping.validate_stream((body or {}).get("mapping"), source)
    except log_mapping.MappingError as exc:
        return error(400, str(exc))
    cfg = settings_module.load()
    try:
        since = (await run_in_threadpool(clickhouse.query, "SELECT toString(now64(3)) AS now", None, cfg=cfg))[0]["now"]
    except (urllib.error.URLError, TimeoutError, ConnectionError):
        return error(502, "ClickHouse is not reachable.")
    with db.connect() as conn:
        saved = saved_source(conn, source)
    if not saved:
        return error(409, "Connect the source first.")
    before = None
    if source == "kafka":
        # Before anything is saved: without the offsets a changed period would store messages twice.
        try:
            before = await run_in_threadpool(record_kafka_reads, saved["config"])
        except kafka_check.KafkaException as exc:
            return error(502, "Kafka did not answer while reading the consumer offsets: " + kafka_check._explain(exc))
    with db.connect() as conn:
        row = conn.execute(
            """INSERT INTO ops.log_mapping (source, mapping, updated_at) VALUES (%s, %s, now())
               ON CONFLICT (source) DO UPDATE SET mapping = EXCLUDED.mapping, updated_at = now()
               RETURNING updated_at""",
            (source, Jsonb(mapping)),
        ).fetchone()
        conn.execute("UPDATE ops.log_source SET state = 'live', updated_at = now() WHERE source = %s", (source,))
    stream_source.write_files(source, saved["config"], "live", mapping, cfg.vector_mapping_dir, before,
                              log_detection.saved_rules())
    return {"source": source, "mapping": mapping, "updated_at": row[0].isoformat(), "since": since}


@internal.post("/vector/{source}/sample")
async def receive_sample(source: str, request: Request):
    """vector posts a few parsed messages here (sinks/<source>_sample). nginx does not proxy /internal."""
    if (bad := unknown(source)):
        return bad
    raw = await request.body()
    try:
        value = json.loads(raw)
        events = value if isinstance(value, list) else [value]
    except ValueError:
        events = [json.loads(line) for line in raw.splitlines() if line.strip()]
    return {"kept": stream_source.add_samples(source, events)}


@internal.post("/vector/{source}/dropped")
async def receive_dropped(source: str, request: Request):
    """vector posts a few messages it did not store, with the reason (sinks/<source>_dropped_out)."""
    if (bad := unknown(source)):
        return bad
    raw = await request.body()
    try:
        value = json.loads(raw)
        events = value if isinstance(value, list) else [value]
    except ValueError:
        events = [json.loads(line) for line in raw.splitlines() if line.strip()]
    return {"kept": stream_source.add_dropped(source, events)}


@router.get("/upload-limit", response_model=LogUploadLimit)
def upload_limit():
    """Maximum bytes allowed per CSV or line-delimited log file."""
    return {"max_bytes": MAX_UPLOAD}


async def _staged_upload(request: Request, handler, *, csv_file: bool):
    size = request.headers.get("content-length")
    too_large = f"The file is larger than {MAX_UPLOAD // (1024 * 1024)} MB."
    if size and size.isdigit() and int(size) > MAX_UPLOAD:
        return error(413, too_large)
    # Count actual bytes even when Content-Length was absent. No partial writes to
    # Vector on a size/encoding failure. Closing the temporary file removes it.
    async with _CSV_SEND:
        try:
            source = upload_stream.Upload()
            with source.file:
                total = 0
                # TLS and HTTP framing commonly deliver a few KiB per chunk. Group
                # small chunks before dispatching compression/encryption to a thread.
                pending = bytearray()
                async for chunk in request.stream():
                    total += len(chunk)
                    if total > MAX_UPLOAD:
                        return error(413, too_large)
                    pending.extend(chunk)
                    if len(pending) >= upload_stream.BLOCK:
                        await run_in_threadpool(source.write, bytes(pending))
                        pending.clear()
                if pending:
                    await run_in_threadpool(source.write, bytes(pending))
                try:
                    await run_in_threadpool(source.prepare, csv_file)
                except ValueError as exc:
                    return error(400, str(exc))
                return await handler(request, source)
        except sqlite3.OperationalError:
            return error(507, "Could not index the upload. Check temporary disk space.")
        except OSError as exc:
            if exc.errno != errno.ENOSPC:
                raise
            return error(507, "Not enough temporary disk space for this file.")


@router.post("/csv")
async def upload_csv(request: Request):
    name = request.query_params.get("name")
    if name and not name.lower().endswith((".csv", ".tsv", ".txt")):
        return error(400, "Choose a .csv, .tsv or .txt file.")
    return await _staged_upload(request, _send_csv, csv_file=True)


async def _send_csv(request: Request, source: upload_stream.Upload):
    columns = source.columns
    read = {"encoding": source.encoding.replace("-sig", ""), "delimiter": source.delimiter}
    access, access_error = log_mapping.csv_access_context(request.query_params, columns)
    if access_error:
        return error(400, access_error)
    profile = log_mapping.profile_id(columns)
    cfg = settings_module.load()
    days = int(cfg.log_retention_days)
    with db.connect() as conn:
        csv_tables(conn)
        saved = conn.execute("SELECT mapping FROM ops.log_csv_profile WHERE profile = %s", (profile,)).fetchone()
        if not saved:
            return error(400, "No mapping is saved for these columns. Map the fields of this file first.")
        if access:
            needed = {"service.name", "http.request.method", "url.path", "http.response.status_code"}
            if access["role"] == "gateway":
                needed.add("destination.address")
            missing = sorted(field for field in needed if not saved[0].get(field))
            if missing:
                return error(400, "Trusted access log needs mapped columns: " + ", ".join(missing))
            if saved[0]["http.response.status_code"].get("kind") != "column" or (
                    access["role"] == "gateway" and saved[0]["destination.address"].get("kind") != "column"):
                return error(400, "Trusted access evidence needs a response status and gateway destination read from each row.")
        rules = csv_rules(conn)
    # The rows go only through the transform built from the saved rules. Until vector runs it (it reloads a changed
    # file within a second or two), a row of a new header shape matches no rule and is dropped (issue #48).
    component = log_mapping.transform_id(rules)
    if not (Path(cfg.vector_mapping_dir) / "transforms" / f"{component}.yaml").is_file():
        log_mapping.write_transform(rules, cfg.vector_mapping_dir)
    try:
        loaded = await run_in_threadpool(vector_client.wait_for_transform, cfg.vector_api_url, component)
    except vector_client.VectorUnavailable:
        return error(502, "vector is not running. Check the vector container and try again.")
    if not loaded:
        return error(503, f"vector has not loaded the saved mapping yet, so no row was sent. If the vector container log "
                          f"shows a configuration error for {component}, vector rejected the transform built from this "
                          "mapping and waiting will not help; otherwise send again in a few seconds.")
    # Any file can be sent at any time, and every row is sent. ClickHouse keeps one row per log line (content_hash,
    # 202611091200_logs_dedupe.sql), so the same file again, an export that overlaps an earlier one, or lines that
    # also came from Kafka or syslog are stored once. Sending again after a failure is safe for the same reason.
    # Body columns of this file's mapping are checked for sensitive types just before sending; only the type codes go
    # along (sade.detections).
    body_columns = log_detection.body_columns(saved[0], log_detection.saved_rules())
    # Without a mapped @timestamp ClickHouse keeps the storage time, so the same file sent again is new rows.
    time_mapped = bool(saved[0].get("@timestamp"))
    file_name = str(request.query_params.get("name") or "")[:256]
    # One upload at a time: an upload is the CSV rows stored between `since` and `until`, which is what cancelling it
    # deletes (services/log_store.py).
    try:
        since = (await run_in_threadpool(clickhouse.query, "SELECT toString(now64(3)) AS now", None, cfg=cfg))[0]["now"]
        # vector answers once the rows are in ClickHouse (acknowledgements in sinks/clickhouse.yaml), so they can be
        # counted right after.
        await run_in_threadpool(source.send, cfg.vector_csv_url, saved[0], days, profile, body_columns, access)
        # Read first: a background merge can fold a repeated line into the earlier row soon after.
        arrived, new = await _upload_counts(since, source.counts.distinct, cfg)
        until = (await run_in_threadpool(clickhouse.query, "SELECT toString(now64(3)) AS now", None, cfg=cfg))[0]["now"]
    except vector_client.VectorUnavailable:
        return error(502, "vector did not store the rows. Check the vector and ClickHouse containers and send the file "
                          "again; rows already stored are not stored twice.")
    except (urllib.error.URLError, TimeoutError, ConnectionError):
        return error(502, "ClickHouse is not reachable.")
    # Every row of the file is one of:
    #   rows_stored          new log lines now in ClickHouse
    #   rows_already_sent    equal to a log line already stored (sent before from any input, or repeated in this file)
    #   older_than_retention dropped by vector: the log time is older than the retention (normalize.yaml)
    #   rows_empty           dropped by vector: no value in any mapped column
    #   rows_unconfirmed     none of the above could be confirmed: not found among the lines that reached ClickHouse
    #                        during the send. vector acknowledged rows it did not store (a transform that rejects them,
    #                        a reload in between), or a background merge already folded a repeat into the line stored
    #                        before. Which one cannot be told, so they are neither "stored" nor "already stored".
    # rows_sent (= the file minus rows_already_sent) is kept for older screens.
    # time_mapped false: no @timestamp, so sending this file again stores its rows again (the screen says so).
    stats = source.counts
    older, empty = stats.older, stats.empty
    unconfirmed = max(0, stats.distinct - arrived)
    already = max(0, stats.rows - older - empty - new - unconfirmed)
    upload_id = None
    try:
        with db.connect() as conn:
            upload_id = log_store.record_upload(conn, file_name=file_name, profile=profile, since=since, until=until,
                                                rows_in_file=stats.rows, rows_stored=new, time_mapped=time_mapped,
                                                rows_already_sent=already, rows_empty=empty,
                                                older_than_retention=older, rows_unconfirmed=unconfirmed)
    except psycopg.Error:
        pass  # the rows are stored; only "cancel this upload" is missing for them
    log_store.forget_cache()
    return {"rows_in_file": stats.rows, "rows_stored": new, "rows_already_sent": already, "rows_empty": empty,
            "rows_unconfirmed": unconfirmed, "rows_sent": stats.rows - already, "columns": columns, "since": since, "profile": profile,
            "older_than_retention": older, "retention_days": days, "time_mapped": time_mapped, "upload_id": upload_id,
            **read}


# ── Uploaded log lines: JSON lines (Caddy, Traefik), nginx or Apache access logs ──

@router.get("/lines/mapping")
def get_lines_mapping():
    """`mapping` is the saved one (None before the first upload); `default_mapping` the suggested keys."""
    with db.connect() as conn:
        mapping, updated = saved_mapping(conn, log_mapping.LINES)
    return {"mapping": mapping, "updated_at": updated, "default_mapping": log_mapping.lines_default_mapping()}


@router.put("/lines/mapping")
async def put_lines_mapping(request: Request):
    body = (await json_body(request)) or {}
    try:
        mapping = log_mapping.validate_stream(body.get("mapping"), log_mapping.LINES)
    except log_mapping.MappingError as exc:
        return error(400, str(exc))
    with db.connect() as conn:
        row = conn.execute(
            """INSERT INTO ops.log_mapping (source, mapping, updated_at) VALUES (%s, %s, now())
               ON CONFLICT (source) DO UPDATE SET mapping = EXCLUDED.mapping, updated_at = now()
               RETURNING updated_at""",
            (log_mapping.LINES, Jsonb(mapping)),
        ).fetchone()
    log_mapping.write_lines_transform(mapping, settings_module.load().vector_mapping_dir, log_detection.saved_rules())
    return {"mapping": mapping, "updated_at": row[0].isoformat()}


@router.post("/lines")
async def upload_lines(request: Request):
    """One log line file. Its lines go through the saved lines mapping (vector reads them like Kafka messages) and are
    stored as CSV uploads are: one upload to cancel, the same counts on the screen."""
    name = request.query_params.get("name")
    if name and not name.lower().endswith(line_upload.EXTENSIONS):
        return error(400, "Choose a .json, .jsonl, .ndjson, .log or .txt file.")
    return await _staged_upload(request, _send_lines, csv_file=False)


async def _send_lines(request: Request, source: upload_stream.Upload):
    name = request.query_params.get("name")
    cfg = settings_module.load()
    days = int(cfg.log_retention_days)
    with db.connect() as conn:
        mapping, _ = saved_mapping(conn, log_mapping.LINES)
    if not mapping:
        return error(400, "No mapping is saved for log lines. Map the fields of this file first.")
    rules = log_detection.saved_rules()
    component = log_mapping.lines_transform_id(mapping, rules)
    if not (Path(cfg.vector_mapping_dir) / "transforms" / f"{component}.yaml").is_file():
        log_mapping.write_lines_transform(mapping, cfg.vector_mapping_dir, rules)
    try:
        loaded = await run_in_threadpool(vector_client.wait_for_transform, cfg.vector_api_url, component, prefix="lines_")
    except vector_client.VectorUnavailable:
        return error(502, "vector is not running. Check the vector container and try again.")
    if not loaded:
        return error(503, f"vector has not loaded the saved mapping yet, so no line was sent. If the vector container log "
                          f"shows a configuration error for {component}, vector rejected the transform built from this "
                          "mapping and waiting will not help; otherwise send again in a few seconds.")
    time_mapped = bool(mapping.get("@timestamp"))
    file_name = str(name or "")[:256]
    try:
        since = (await run_in_threadpool(clickhouse.query, "SELECT toString(now64(3)) AS now", None, cfg=cfg))[0]["now"]
        await run_in_threadpool(source.send, cfg.vector_lines_url, mapping, days)
        # Read first: a background merge can fold a repeated line into the earlier row soon after.
        arrived, new = await _upload_counts(since, source.counts.distinct, cfg)
        until = (await run_in_threadpool(clickhouse.query, "SELECT toString(now64(3)) AS now", None, cfg=cfg))[0]["now"]
    except vector_client.VectorUnavailable:
        return error(502, "vector did not store the lines. Check the vector and ClickHouse containers and send the "
                          "file again; lines already stored are not stored twice.")
    except (urllib.error.URLError, TimeoutError, ConnectionError):
        return error(502, "ClickHouse is not reachable.")
    # Every line of the file is one of: stored now, equal to a line already stored, older than the retention, not a
    # JSON object or access log line (rows_unparsed), or no request in it (rows_not_request). The last two are the
    # upload's rows_empty in its history. Different lines sent but not among the lines that reached ClickHouse are
    # rows_unconfirmed (see the CSV upload).
    stats = source.counts
    read = {"encoding": source.encoding.replace("-sig", ""), "console_lines": stats.console}
    empty = stats.unparsed + stats.not_request
    sent = stats.rows - empty - stats.older
    unconfirmed = max(0, stats.distinct - arrived)
    already = max(0, sent - new - unconfirmed)
    upload_id = None
    try:
        with db.connect() as conn:
            upload_id = log_store.record_upload(conn, file_name=file_name, profile=log_mapping.LINES, since=since,
                                                until=until, rows_in_file=stats.rows, rows_stored=new,
                                                time_mapped=time_mapped, rows_already_sent=already, rows_empty=empty,
                                                older_than_retention=stats.older, rows_unconfirmed=unconfirmed)
    except psycopg.Error:
        pass  # the lines are stored; only "cancel this upload" is missing for them
    log_store.forget_cache()
    return {"rows_in_file": stats.rows, "rows_stored": new, "rows_already_sent": already, "rows_empty": empty,
            "rows_unconfirmed": unconfirmed, "rows_unparsed": stats.unparsed, "rows_not_request": stats.not_request, "rows_sent": sent,
            "since": since, "profile": log_mapping.LINES, "older_than_retention": stats.older, "retention_days": days,
            "time_mapped": time_mapped, "upload_id": upload_id, **read}


_CSV_SEND = asyncio.Lock()
# Log lines this upload added: CSV rows stored since the upload began whose row key was not stored before. The key is
# the table's (service.name, @timestamp, content_hash): ClickHouse keeps one row per key, and content_hash alone
# is not enough, because a row without a mapped @timestamp gets the storage time and is stored again as a new row.
# The first stored row of equal lines is the one ClickHouse keeps (keep_rank), so an earlier row is never merged away.
NEW_LINES = ("SELECT uniqExact(`service.name`, `@timestamp`, content_hash) AS n FROM logs"
             " WHERE ingested_at >= {since:DateTime64(3)} AND `log.source` = 'csv'"
             " AND (`service.name`, `@timestamp`, content_hash) NOT IN"
             " (SELECT `service.name`, `@timestamp`, content_hash FROM logs WHERE ingested_at < {since:DateTime64(3)}"
             "  AND content_hash IN (SELECT content_hash FROM logs WHERE ingested_at >= {since:DateTime64(3)}"
             "  AND `log.source` = 'csv'))")
# Log lines that reached ClickHouse since the upload began, new or equal to one stored before (until a merge folds it
# into the earlier row). Fewer than the different lines sent: some could not be confirmed (rows_unconfirmed).
ARRIVED_LINES = ("SELECT uniqExact(`service.name`, `@timestamp`, content_hash) AS n FROM logs"
                 " WHERE ingested_at >= {since:DateTime64(3)} AND `log.source` = 'csv'")

# Avoid holding millions of distinct keys in RAM for very large uploads.
# Group in table sorting-key order and allow ClickHouse to spill to disk.
_GROUP_SETTINGS = (" SETTINGS optimize_aggregation_in_order = 1, max_threads = 4,"
                   " max_bytes_before_external_group_by = 268435456")
_LARGE_ARRIVED = ("SELECT count() AS n FROM (SELECT `service.name`, `@timestamp`, content_hash FROM logs"
                  " WHERE ingested_at >= {since:DateTime64(3)} AND `log.source` = 'csv'"
                  " GROUP BY `service.name`, `@timestamp`, content_hash)" + _GROUP_SETTINGS)
_LARGE_NEW = ("SELECT count() AS n FROM (SELECT `service.name`, `@timestamp`, content_hash FROM logs"
              " GROUP BY `service.name`, `@timestamp`, content_hash"
              " HAVING min(ingested_at) >= {since:DateTime64(3)} AND countIf(`log.source` = 'csv') > 0)"
              + _GROUP_SETTINGS)


async def _upload_counts(since, distinct: int, cfg) -> tuple[int, int]:
    queries = (_LARGE_ARRIVED, _LARGE_NEW) if distinct > 10_000_000 else (ARRIVED_LINES, NEW_LINES)
    arrived, new = [int((await run_in_threadpool(clickhouse.query, sql, {"since": since}, timeout=1800, cfg=cfg))[0]["n"])
                    for sql in queries]
    return arrived, new


# ── Deleting stored rows (services/log_store.py): one CSV upload, or everything one input stored ──

@router.get("/csv/uploads")
def csv_uploads():
    cfg = settings_module.load()
    with db.connect() as conn:
        return {"uploads": log_store.uploads(conn, cfg=cfg), "summary": log_store.upload_summary(conn)}


@router.delete("/csv/uploads/{upload_id}")
async def cancel_csv_upload(upload_id: int):
    cfg = settings_module.load()

    def run():
        with db.connect() as conn:
            out = log_store.delete_upload(conn, upload_id, cfg)
            if out["rows_deleted"]:
                conn.execute(f"NOTIFY {NOTIFY_CHANNEL}")
            return out
    try:
        out = await run_in_threadpool(run)
    except log_store.StoreError as exc:
        return error(404 if "No such" in str(exc) else 409, str(exc))
    except (urllib.error.URLError, TimeoutError, ConnectionError):
        return error(502, "ClickHouse is not reachable, so nothing was deleted.")
    log_store.forget_cache()
    return out


@router.delete("/stored/{source}")
async def delete_stored(source: str, confirm: str = ""):
    """Every row one input stored. `confirm` must repeat the source name, so a stray request deletes nothing."""
    if source not in log_store.SOURCES:
        return error(404, f"unknown source {source}")
    if confirm != source:
        return error(400, "Repeat the source name in confirm to delete its stored rows.")
    cfg = settings_module.load()

    def run():
        with db.connect() as conn:
            out = log_store.delete_source(conn, source, cfg)
            if out["rows_deleted"]:
                conn.execute(f"NOTIFY {NOTIFY_CHANNEL}")
            return out
    try:
        out = await run_in_threadpool(run)
    except (urllib.error.URLError, TimeoutError, ConnectionError):
        return error(502, "ClickHouse is not reachable, so nothing was deleted.")
    log_store.forget_cache()
    return out


# Rows stored before the log.source column have '' and came from the CSV upload.
SOURCE_OF = "if(`log.source` = '', 'csv', `log.source`)"
LOG_SOURCES = ("csv",) + stream_source.SOURCES


API_FIELDS = ("service.name", "http.request.method", "url.path")
FILLED = ", ".join(f"countIf(`{f}` != '') AS `{f}`" for f in API_FIELDS)


@router.get("/preview")
def preview(since: str, source: str | None = None):
    if not SINCE.match(since):
        return error(400, "since must be a ClickHouse time from the upload response")
    if source is not None and source not in LOG_SOURCES:
        return error(400, "source must be csv, syslog or kafka")
    cfg = settings_module.load()
    where = "ingested_at >= {since:DateTime64(3)}" + (f" AND {SOURCE_OF} = {{source:String}}" if source else "")
    params = {"since": since, "source": source} if source else {"since": since}
    try:
        counts = clickhouse.query(f"SELECT count() AS n, {FILLED} FROM logs FINAL WHERE {where}", params, cfg=cfg)[0]
        sample = clickhouse.query(
            f"SELECT * EXCEPT (ingested_at, `log.source`, content_hash, keep_rank) FROM logs FINAL WHERE {where} "
            f"ORDER BY ingested_at LIMIT {PREVIEW_ROWS}", params, cfg=cfg)
    except (urllib.error.URLError, TimeoutError, ConnectionError):
        return error(502, "ClickHouse is not reachable.")
    for row in sample:
        row["@timestamp"] = clickhouse.iso(row.get("@timestamp"))
    # filled: rows of this upload with a value in each field an API needs. 0 for all three means nothing in it can
    # become an API, so the CSV screen does not apply it (issue #48).
    return {"rows": int(counts["n"]), "sample": sample, "filled": {f: int(counts[f]) for f in API_FIELDS}}


@router.get("/status")
def status():
    cfg = settings_module.load()
    out = {"vector": vector_client.streams_healthy(cfg.vector_api_url), "clickhouse": None, "mapping_updated_at": None, "analysis": None}
    try:
        row = clickhouse.query(
            "SELECT count() AS rows, toString(max(ingested_at)) AS last_ingested, "
            "toString(min(`@timestamp`)) AS first_seen, toString(max(`@timestamp`)) AS last_seen FROM logs FINAL", cfg=cfg)[0]
        rows = int(row["rows"])
        out["clickhouse"] = {"rows": rows, "last_ingested_at": clickhouse.iso(row["last_ingested"]) if rows else None,
                             "first_seen": clickhouse.iso(row["first_seen"]) if rows else None,
                             "last_seen": clickhouse.iso(row["last_seen"]) if rows else None, "sources": {}}
        for r in clickhouse.query(
                f"SELECT {SOURCE_OF} AS src, count() AS rows, toString(max(ingested_at)) AS last_ingested FROM logs FINAL GROUP BY src",
                cfg=cfg):
            out["clickhouse"]["sources"][r["src"]] = {"rows": int(r["rows"]), "last_ingested_at": clickhouse.iso(r["last_ingested"])}
    except (urllib.error.URLError, TimeoutError, ConnectionError):
        pass
    with db.connect() as conn:
        _, out["mapping_updated_at"] = saved_mapping(conn)
        latest = conn.execute(
            "SELECT payload->>'sade.job_id', created_at FROM staging.log_inventory WHERE status = 'done'"
            " ORDER BY created_at DESC, id DESC LIMIT 1").fetchone()
        # Rows stored and deletions after the newest analysis, rows no service can be found for.
        out["freshness"] = log_store.freshness(conn, cfg)
    if latest:
        out["analysis"] = {"job_id": latest[0], "created_at": latest[1].isoformat()}
    out["streams"] = stream_states((out["clickhouse"] or {}).get("sources"), out["vector"])
    return out


@router.get("/unknown-services", response_model=UnnamedServiceSummary)
def unknown_services():
    """Only grouped metadata; no raw log line or individual client IP leaves the backend."""
    try:
        return log_store.unnamed_service_summary(settings_module.load())
    except (urllib.error.URLError, TimeoutError, ConnectionError):
        return error(502, "ClickHouse is not reachable.")


@router.get("/service-name-rules", response_model=ServiceNameRules)
def get_service_name_rules():
    with db.connect() as conn:
        return {"rules": service_name_rules.load(conn)}


@router.put("/service-name-rules", response_model=ServiceNameRules)
def put_service_name_rules(body: ServiceNameRules):
    try:
        with db.connect() as conn:
            return {"rules": service_name_rules.save(conn, [rule.model_dump() for rule in body.rules])}
    except service_name_rules.RuleError as exc:
        return error(400, str(exc))


@router.post("/analyze")
def analyze():
    with db.connect() as conn:
        now = conn.execute("SELECT now()").fetchone()[0]
        conn.execute(f"NOTIFY {NOTIFY_CHANNEL}")
    return {"requested_at": now.isoformat()}


def latest(table: str) -> dict:
    """Newest finished staging row as it is; payload is log_inventory.json / log_flow.json. All null before the first run."""
    with db.connect() as conn:
        row = conn.execute(
            f"SELECT id, job_id, source_ref, created_at, payload FROM staging.{table} WHERE status = 'done'"
            " ORDER BY created_at DESC, id DESC LIMIT 1").fetchone()
    if not row:
        return {"id": None, "job_id": None, "source_ref": None, "created_at": None, "payload": None}
    return {"id": str(row[0]), "job_id": str(row[1]) if row[1] else None, "source_ref": row[2],
            "created_at": row[3].isoformat(), "payload": row[4]}


@inputs.get("/inventory")
def inventory() -> dict:
    return latest("log_inventory")


@inputs.get("/flow")
def flow() -> dict:
    return latest("log_flow")
