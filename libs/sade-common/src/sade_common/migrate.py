"""Apply ordered PostgreSQL migrations to new and existing databases."""

import hashlib
import sys
from pathlib import Path

from sade_common.db import connect


def apply_migrations(directory: Path) -> list[str]:
    applied: list[str] = []
    with connect(autocommit=True) as conn:
        # One migrator at a time, including when two deployments start together.
        conn.execute("SELECT pg_advisory_lock(730101)")
        try:
            conn.execute("""CREATE TABLE IF NOT EXISTS public.schema_migrations (
                filename text PRIMARY KEY,
                applied_at timestamptz NOT NULL DEFAULT now(),
                sha256 text NOT NULL)""")
            for path in sorted(directory.glob("*.sql")):
                body = path.read_bytes()
                digest = hashlib.sha256(body).hexdigest()
                row = conn.execute(
                    "SELECT sha256 FROM public.schema_migrations WHERE filename=%s", (path.name,)
                ).fetchone()
                if row:
                    if row[0] != digest:
                        raise RuntimeError(f"Migration changed after application: {path.name}")
                    continue
                with conn.transaction():
                    conn.execute(body.decode("utf-8"))
                    conn.execute(
                        "INSERT INTO public.schema_migrations(filename, sha256) VALUES (%s, %s)",
                        (path.name, digest),
                    )
                applied.append(path.name)
        finally:
            conn.execute("SELECT pg_advisory_unlock(730101)")
    return applied


def main() -> None:
    directory = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("db/postgres/migrations")
    for name in apply_migrations(directory):
        print(f"applied {name}")


if __name__ == "__main__":
    main()
