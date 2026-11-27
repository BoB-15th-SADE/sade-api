"""PostgreSQL connection pool for request handlers."""

import threading
from collections.abc import Iterator
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from sade_common import settings

_pool: ConnectionPool | None = None
_lock = threading.Lock()


def get_pool() -> ConnectionPool:
    # Opened on first use so the app (and /api/health) starts while the database is still coming up.
    global _pool
    with _lock:
        if _pool is None:
            _pool = ConnectionPool(
                settings.load().database_url,
                min_size=1,
                max_size=10,
                timeout=5,
                kwargs={"row_factory": dict_row, "connect_timeout": 5},
                open=True,
                name="sade-backend",
            )
        return _pool


def close_pool() -> None:
    global _pool
    with _lock:
        if _pool is not None:
            _pool.close()
            _pool = None


@contextmanager
def connection() -> Iterator[psycopg.Connection]:
    """One pooled connection, committed or rolled back on exit.

    Handlers open it themselves after FastAPI has validated the request, so a 422 never touches the database.
    """
    with get_pool().connection() as conn:
        yield conn
