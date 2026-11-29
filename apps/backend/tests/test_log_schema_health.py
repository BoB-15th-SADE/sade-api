"""Two things backend does without a screen asking: bring an existing sade.logs up to the later migrations at start
(logs.apply_columns, apply_dedupe), and tell whether a live syslog/Kafka source still collects (logs.stream_health).
ClickHouse is a stand-in that keeps table names and columns."""
import datetime as dt

from sade_backend.api import logs


class Cfg:
    clickhouse_db = "sade"
    log_retention_days = 30


def run(monkeypatch, tables: dict) -> list[str]:
    """tables: {name: (engine, [columns])}. Returns the statements run, in order."""
    done: list[str] = []

    def query(sql, params=None, cfg=None, **_):
        name = (params or {}).get("name")
        if "system.tables" in sql:
            return [{"engine": tables[name][0]}] if name in tables else []
        if "system.columns" in sql:
            return [{"name": c} for c in tables.get(name, ("", []))[1]]
        raise AssertionError(sql)

    def execute(sql, params=None, cfg=None, **_):
        done.append(sql)
        if sql.startswith("ALTER TABLE logs ADD COLUMN IF NOT EXISTS"):
            column = sql.split("`")[1]
            if column not in tables["logs"][1]:
                tables["logs"][1].append(column)
        elif sql.startswith(f"CREATE TABLE IF NOT EXISTS {logs.NEW_LOGS} AS logs"):
            tables[logs.NEW_LOGS] = ("ReplacingMergeTree", list(tables["logs"][1]))
        elif sql.startswith("EXCHANGE TABLES"):
            tables["logs"], tables[logs.NEW_LOGS] = tables[logs.NEW_LOGS], tables["logs"]
        elif sql.startswith("RENAME TABLE"):
            _, _, old, _, new = sql.split()
            tables[new] = tables.pop(old)

    monkeypatch.setattr(logs.clickhouse, "query", query)
    monkeypatch.setattr(logs.clickhouse, "execute", execute)
    logs.apply_columns(Cfg)
    logs.apply_dedupe(Cfg)
    return done


OLD = ["@timestamp", "service.name", "http.response.body.content", "ingested_at"]
FILL = "ALTER TABLE logs MATERIALIZE COLUMN `event_id`"


def test_an_install_from_before_the_detections_gets_them_before_the_table_is_copied(monkeypatch):
    tables = {"logs": ("MergeTree", list(OLD))}
    done = run(monkeypatch, tables)
    create = next(i for i, sql in enumerate(done) if sql.startswith(f"CREATE TABLE IF NOT EXISTS {logs.NEW_LOGS}"))
    assert done.index(FILL) < create
    # log analysis helper tables exist before any analysis run (path_counts reads them)
    assert any("log_fronts" in sql for sql in done) and any("log_ip_names" in sql for sql in done)
    assert any("`sade.detections`" in sql for sql in done[:create])
    assert tables["logs"][0] == "ReplacingMergeTree"
    assert {"sade.detections", "event_id", "log.source", "content_hash"} <= set(tables["logs"][1])
    assert logs.BACKUP_LOGS in tables


def test_a_table_already_converted_without_them_gets_them_and_is_not_copied(monkeypatch):
    tables = {"logs": ("ReplacingMergeTree", OLD + ["log.source", "content_hash", "keep_rank"])}
    done = run(monkeypatch, tables)
    assert {"sade.detections", "event_id"} <= set(tables["logs"][1])
    # The logs table is not copied. Helper tables and the default service-name function are ensured at startup.
    assert not any(sql.startswith(("CREATE", "INSERT")) and "log_fronts" not in sql and "log_ip_names" not in sql
                   and "sade_resolved_service" not in sql
                   for sql in done)


def test_event_ids_are_given_once(monkeypatch):
    tables = {"logs": ("ReplacingMergeTree", OLD + ["log.source", "sade.detections", "event_id", "content_hash", "keep_rank"])}
    assert FILL not in run(monkeypatch, tables)


def test_a_conversion_stopped_half_way_copies_the_old_columns_by_name(monkeypatch):
    old = OLD + ["log.source", "content_hash", "keep_rank"]
    tables = {"logs": ("ReplacingMergeTree", list(old)), logs.OLD_LOGS: ("MergeTree", list(old))}
    insert = next(sql for sql in run(monkeypatch, tables) if sql.startswith("INSERT"))
    assert insert.startswith("INSERT INTO logs (" + ", ".join(f"`{c}`" for c in old) + ") SELECT *")


NOW = 1_800_000_000.0


def iso(seconds_ago: float) -> str:
    return dt.datetime.fromtimestamp(NOW - seconds_ago, dt.timezone.utc).isoformat().replace("+00:00", "Z")


def health(source, last_stored, lag=None, vector_ok=True, state="live"):
    return logs.stream_health(source, {}, state, iso(86_400), last_stored, vector_ok, NOW, kafka_lag=lambda _: lag or {})


def test_preview_waits_and_vector_down_needs_a_look():
    assert health("kafka", None, state="preview")["status"] == "waiting"
    assert health("kafka", iso(0), vector_ok=False)["reason"] == "vector_down"


def test_kafka_needs_a_look_only_when_messages_wait_and_nothing_is_stored():
    stuck = health("kafka", iso(600), {"lag": 42})
    assert (stuck["status"], stuck["reason"], stuck["lag"], stuck["quiet_minutes"]) == ("check", "kafka_stuck", 42, 10)
    assert health("kafka", iso(60), {"lag": 42})["status"] == "ok"
    # nothing waiting: a quiet topic is fine however long ago the last row came
    assert health("kafka", iso(9_999_999), {"lag": 0})["status"] == "ok"
    down = health("kafka", iso(0), {"error": "No Kafka answer within 5 s."})
    assert (down["status"], down["reason"], down["error"]) == ("check", "kafka_error", "No Kafka answer within 5 s.")


def test_syslog_quiet_for_an_hour_needs_a_look():
    assert health("syslog", iso(4000))["reason"] == "syslog_quiet"
    assert health("syslog", iso(60))["status"] == "ok"
    # went live a minute ago and nothing came yet: not yet
    assert logs.stream_health("syslog", {}, "live", iso(60), None, True, NOW)["status"] == "ok"


def test_an_install_from_before_the_priority_evidence_gets_the_column(monkeypatch):
    # An install whose ClickHouse volume predates 202611151100, so log analysis asked for a missing column.
    tables = {"logs": ("ReplacingMergeTree", OLD + ["log.source", "sade.detections", "event_id", "content_hash", "keep_rank"])}
    done = run(monkeypatch, tables)
    assert "sade.priority_evidence" in tables["logs"][1]
    assert FILL not in done  # adding it does not give stored rows new IDs


def test_every_logs_column_a_clickhouse_migration_adds_is_also_added_at_start():
    """docker-entrypoint-initdb.d runs db/clickhouse/migrations only on an empty volume. A column added there must
    also be in logs.apply_columns or apply_dedupe, or every install from before the file lacks it."""
    import re
    from pathlib import Path
    folder = Path(__file__).resolve().parents[3] / "db" / "clickhouse" / "migrations"
    added = set()
    for path in folder.glob("*.sql"):
        added.update(re.findall(r"ALTER TABLE sade\.logs ADD COLUMN IF NOT EXISTS `([^`]+)`", path.read_text(encoding="utf-8")))
    at_start = " ".join(v for v in vars(logs).values() if isinstance(v, str)) + " ".join(
        (*logs.DEDUPE_COLUMNS, *logs.ROUTE_EVIDENCE_COLUMNS))
    missing = sorted(c for c in added if f"`{c}`" not in at_start)
    assert added and missing == []
