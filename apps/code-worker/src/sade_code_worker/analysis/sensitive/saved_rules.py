"""The Data Types rules people saved (ops.sensitive_rules), read when a classification job starts.

The newest version is read inside the transaction that pins the job's rule snapshot, so a rule saved after that
moment waits for the next job (backend queues one per input when rules are saved). The payload goes through the
same conversion as a --rules file (sade_common.sensitive.code_worker_config inside rules.validate_config); no new
rule grammar. Nothing here reads or keeps a field value.
"""
import psycopg
from psycopg.rows import tuple_row

from sade_common import sensitive

from .rules import validate_config

_LATEST = "SELECT version, payload FROM ops.sensitive_rules ORDER BY version DESC LIMIT 1"


def read(conn):
    """(payload, record), or (None, record) when the saved rules cannot be used.

    record is what the job payload and the report keep as `saved_rules`:
    {version: ops.sensitive_rules version, current: sade_common.sensitive.effective version (the hash CSV, syslog and
    Kafka report too)}, or {version: null, current: null, error: <exception name>} when the caller falls back to its
    own rules. The error is a type name only: no rule text, value or connection detail.
    """
    try:
        # A savepoint: a missing table or a lost statement does not abort the caller's pinning transaction.
        with conn.transaction(), conn.cursor(row_factory=tuple_row) as cur:
            row = cur.execute(_LATEST).fetchone()
        if row is None:
            raise LookupError("no saved rules")
        version, payload = row[0], row[1]
        validate_config(payload)
        current = sensitive.effective(payload).version
    except (psycopg.Error, LookupError, ValueError, TypeError, AttributeError) as error:
        return None, {"version": None, "current": None, "error": type(error).__name__}
    return payload, {"version": version, "current": current}
