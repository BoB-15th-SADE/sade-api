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


def main():
    if os.getenv("SADE_DEMO_SEED") != "1":
        raise RuntimeError("The public listener cannot initialize data.")
    apply_migrations(Path("/workspace/db/postgres/migrations"))
    subprocess.run([sys.executable, "deploy/public-bank/native_seed.py", "--install", "/image-data/native.json"], check=True)
    with connect() as conn:
        conn.execute("""UPDATE ops.ai_context SET business_context=%s, infrastructure_md=%s,
                       infrastructure_filename='bank-infrastructure.md' WHERE singleton""",
                     ("Meridian은 모바일 뱅킹과 제휴사 오픈뱅킹을 운영합니다. 모바일 거래는 고객 게이트웨이로, 제휴사 계좌 조회는 제휴 게이트웨이로 접수합니다.",
                      "이체 서비스는 이상거래 확인, 원장 반영, 결과 알림을 연결합니다. 제휴사 요청은 고객 동의 확인을 거칩니다."))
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
