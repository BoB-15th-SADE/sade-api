"""Shared fixtures for the PostgreSQL tests (skipped unless SADE_TEST_DATABASE_URL is set).

The test session rebuilds the test database from db/postgres/migrations: it drops the staging, result and ops
schemas and applies every file in name order, so each run also checks that the files apply to an empty
database. It refuses a database whose name does not end in `_test`, and the ports of other sessions' test
databases (implementation_guide.md 3장, 11-08). The address comes only from SADE_TEST_DATABASE_URL; there is no
default. The backend's own test database:

    docker run -d --name sade-backend-dbtest -e POSTGRES_USER=sade -e POSTGRES_PASSWORD=sade-dev
        -e POSTGRES_DB=sade_test -p 127.0.0.1:55441:5432 postgres:16-alpine   (one command)
    SADE_TEST_DATABASE_URL=postgresql://sade:sade-dev@127.0.0.1:55441/sade_test uv run pytest apps/backend
"""

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from psycopg.conninfo import conninfo_to_dict

from sade_backend import db
from sade_backend.main import app
from sade_common import db as common_db

TEST_URL = os.environ.get("SADE_TEST_DATABASE_URL")
MIGRATIONS = Path(__file__).resolve().parents[3] / "db" / "postgres" / "migrations"
APPLIED: list[str] = []
# Host ports of test databases that belong to other sessions: the mapper's and the integration check's.
OTHER_SESSION_PORTS = {"55432": "sade-mapper-dbtest", "55433": "sade-check"}


def refuse_other_session_port(url: str) -> None:
    port = str(conninfo_to_dict(url).get("port", "5432"))
    if port in OTHER_SESSION_PORTS:
        pytest.fail(f"refusing port {port}: it belongs to {OTHER_SESSION_PORTS[port]}. Use sade-backend-dbtest (55441)")


@pytest.fixture(autouse=True)
def no_running_clickhouse(monkeypatch):
    """/status reads ClickHouse for the log freshness (services/log_store.py). Tests never read a running stack's
    ClickHouse by accident: the address refuses at once unless a test sets its own (SADE_TEST_CLICKHOUSE_URL)."""
    from sade_backend.services import log_store
    monkeypatch.setenv("SADE_CLICKHOUSE_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("SADE_NOTIFICATION_WORKER", "0")
    log_store.forget_cache()


@pytest.fixture(scope="session")
def conn():
    if not TEST_URL:
        pytest.skip("SADE_TEST_DATABASE_URL is not set")
    refuse_other_session_port(TEST_URL)
    with common_db.connect(TEST_URL) as c:
        c.rollback()  # connect() leaves its check query's transaction open
        c.autocommit = True
        name = c.execute("SELECT current_database()").fetchone()[0]
        if not name.endswith("_test"):
            pytest.fail(f"refusing to rebuild database {name!r}: the name must end in _test")
        c.execute("DROP SCHEMA IF EXISTS staging, result, ops CASCADE")
        for sql in sorted(MIGRATIONS.glob("*.sql")):
            c.execute(sql.read_text(encoding="utf-8"))
            APPLIED.append(sql.name)
        yield c


@pytest.fixture(scope="session")
def applied_migrations(conn) -> list[str]:
    """Migration file names applied to the rebuilt database, in order."""
    return list(APPLIED)


@pytest.fixture(scope="session")
def client(conn):
    old = os.environ.get("SADE_DATABASE_URL")
    old_slack_worker = os.environ.get("SADE_NOTIFICATION_WORKER")
    os.environ["SADE_NOTIFICATION_WORKER"] = "0"  # Tests drive the worker with a fake Slack transport explicitly.
    os.environ["SADE_DATABASE_URL"] = TEST_URL
    db.close_pool()
    with TestClient(app) as c:
        yield c
    db.close_pool()
    if old_slack_worker is None:
        os.environ.pop("SADE_NOTIFICATION_WORKER", None)
    else:
        os.environ["SADE_NOTIFICATION_WORKER"] = old_slack_worker
    if old is None:
        os.environ.pop("SADE_DATABASE_URL", None)
    else:
        os.environ["SADE_DATABASE_URL"] = old
