"""One-shot operator entry point for the isolated, immutable demo publication."""
import base64
import os
from pathlib import Path
import subprocess
import sys
from urllib.request import Request, urlopen

from sade_common.db import connect
from sade_common.migrate import apply_migrations


def clickhouse(statement):
    identity = (os.environ["CLICKHOUSE_USER"] + ":" + os.environ["CLICKHOUSE_PASSWORD"]).encode()
    request = Request(os.getenv("SADE_CLICKHOUSE_URL", "http://clickhouse:8123"),
                      data=statement.encode(), headers={"Authorization": "Basic " + base64.b64encode(identity).decode()})
    with urlopen(request, timeout=20) as response:
        response.read()


def install_bank_context(conn):
    directory = Path(__file__).with_name("data")
    filename = "bank-infrastructure.md"
    business = (directory / "business-context.txt").read_text(encoding="utf-8").strip()
    infrastructure = (directory / filename).read_text(encoding="utf-8").strip()
    conn.execute("""
        UPDATE ops.ai_context AS current
        SET business_context = bank.business, infrastructure_md = bank.infrastructure,
            infrastructure_filename = bank.filename, version = current.version + 1, updated_at = now()
        FROM (VALUES (%s::text, %s::text, %s::text)) AS bank(business, infrastructure, filename)
        WHERE current.singleton AND
              (current.business_context, current.infrastructure_md, current.infrastructure_filename)
              IS DISTINCT FROM (bank.business, bank.infrastructure, bank.filename)
        """, (business, infrastructure, filename))


def main():
    if os.getenv("SADE_DEMO_SEED") != "1":
        raise RuntimeError("The public listener cannot initialize data.")
    apply_migrations(Path("/workspace/db/postgres/migrations"))
    subprocess.run([sys.executable, "deploy/public-bank/native_seed.py", "--install", "/image-data/native.json"], check=True)
    with connect() as conn:
        install_bank_context(conn)
        conn.execute("""DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='demo_reader') THEN
                      CREATE ROLE demo_reader LOGIN PASSWORD 'public-read'; END IF; END $$""")
        conn.execute("ALTER ROLE demo_reader SET default_transaction_read_only = on")
        conn.execute("GRANT USAGE ON SCHEMA ops, staging, result TO demo_reader")
        conn.execute("GRANT SELECT ON ALL TABLES IN SCHEMA ops, staging, result TO demo_reader")
        conn.execute("REVOKE ALL ON ops.secrets, ops.ai_provider FROM demo_reader")
    clickhouse("CREATE USER IF NOT EXISTS demo_reader IDENTIFIED WITH sha256_password BY 'public-read' SETTINGS readonly=1")
    clickhouse("GRANT SELECT ON sade.* TO demo_reader")


if __name__ == "__main__":
    main()
