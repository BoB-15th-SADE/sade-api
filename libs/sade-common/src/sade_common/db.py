import psycopg

from sade_common import settings


def connect(url: str | None = None, *, timeout: int = 5, autocommit: bool = False) -> psycopg.Connection:
    """Open a PostgreSQL connection and confirm it answers a query."""
    conn = psycopg.connect(url or settings.load().database_url, connect_timeout=timeout, autocommit=autocommit)
    conn.execute("SELECT 1")
    if not autocommit:
        # The health check must not become an implicit outer transaction around
        # jobs.claim/finish; their explicit transactions must really commit.
        conn.rollback()
    return conn
