import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str
    clickhouse_url: str = "http://clickhouse:8123"
    clickhouse_db: str = "sade"
    clickhouse_user: str = "sade"
    clickhouse_password: str = ""
    vector_csv_url: str = "http://vector:8080/csv"
    # uploaded log line files (JSON lines, access logs): deploy/vector/sources/lines_upload.yaml
    vector_lines_url: str = "http://vector:8081/lines"
    vector_api_url: str = "http://vector:8686"
    vector_mapping_dir: str = "/var/lib/sade/vector-mapping"
    # ClickHouse sade.logs keeps rows this many days (postgres_tables.md 5장: 30, can be changed)
    log_retention_days: int = 30
    # Small API/day aggregates outlive raw log lines.
    log_daily_retention_days: int = 400


def _days(value: str | None) -> int:
    if value is None or not value.strip():
        return Settings.log_retention_days
    days = int(value)
    if not 1 <= days <= 3650:
        raise RuntimeError("SADE_LOG_RETENTION_DAYS must be 1 to 3650")
    return days


def _daily_days(value: str | None) -> int:
    if value is None or not value.strip():
        return Settings.log_daily_retention_days
    days = int(value)
    if not 1 <= days <= 3650:
        raise RuntimeError("SADE_LOG_DAILY_RETENTION_DAYS must be 1 to 3650")
    return days


def load() -> Settings:
    url = os.environ.get("SADE_DATABASE_URL")
    if not url:
        raise RuntimeError("SADE_DATABASE_URL is not set")
    env = os.environ.get
    return Settings(
        database_url=url,
        clickhouse_url=env("SADE_CLICKHOUSE_URL", Settings.clickhouse_url),
        clickhouse_db=env("CLICKHOUSE_DB", Settings.clickhouse_db),
        clickhouse_user=env("CLICKHOUSE_USER", Settings.clickhouse_user),
        clickhouse_password=env("CLICKHOUSE_PASSWORD", Settings.clickhouse_password),
        vector_csv_url=env("SADE_VECTOR_CSV_URL", Settings.vector_csv_url),
        vector_lines_url=env("SADE_VECTOR_LINES_URL", Settings.vector_lines_url),
        vector_api_url=env("SADE_VECTOR_API_URL", Settings.vector_api_url),
        vector_mapping_dir=env("SADE_VECTOR_MAPPING_DIR", Settings.vector_mapping_dir),
        log_retention_days=_days(env("SADE_LOG_RETENTION_DAYS")),
        log_daily_retention_days=_daily_days(env("SADE_LOG_DAILY_RETENTION_DAYS")),
    )
