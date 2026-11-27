"""ClickHouse over its HTTP interface. Values go in as server-side query parameters, never into the SQL text."""
import base64
import json
import urllib.parse
import urllib.request

from sade_common import settings as settings_module

LOGS_TABLE = "logs"


def _post(sql: str, params: dict | None, timeout: int, cfg) -> bytes:
    cfg = cfg or settings_module.load()
    args = {"database": cfg.clickhouse_db, "default_format": "JSON"}
    args.update({f"param_{k}": str(v) for k, v in (params or {}).items()})
    url = f"{cfg.clickhouse_url.rstrip('/')}/?{urllib.parse.urlencode(args)}"
    req = urllib.request.Request(url, data=sql.encode(), method="POST")
    token = base64.b64encode(f"{cfg.clickhouse_user}:{cfg.clickhouse_password}".encode()).decode()
    req.add_header("Authorization", f"Basic {token}")
    with urllib.request.urlopen(req, timeout=timeout) as res:
        return res.read()


def query(sql: str, params: dict | None = None, *, timeout: int = 30, cfg=None) -> list[dict]:
    """Run a SELECT and return its rows. `sql` must not end with a FORMAT clause."""
    return json.loads(_post(sql, params, timeout, cfg))["data"]


def execute(sql: str, params: dict | None = None, *, timeout: int = 30, cfg=None) -> None:
    """Run a statement that returns no rows (ALTER, ...)."""
    _post(sql, params, timeout, cfg)


def iso(value: str | None) -> str | None:
    """ClickHouse DateTime64 text (UTC) → ISO 8601 with Z."""
    if not value:
        return None
    return value.replace(" ", "T") + ("" if value.endswith("Z") else "Z")
