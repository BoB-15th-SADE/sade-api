"""Classifier staging access. Connections and transactions belong to callers.

CodeScan alone writes the original artifacts. This module writes only judgments.
"""
import hashlib
import json
from datetime import datetime, timezone
from uuid import UUID, uuid4

from psycopg.types.json import Jsonb

# New results carry a precomputed fingerprint. Historic rows use PostgreSQL's
# built-in SHA-256 without transferring a potentially huge detailed report.
JUDGMENT_FINGERPRINT_SQL = """COALESCE(analysis->>'fingerprint',
    encode(sha256(convert_to(jsonb_build_array(status,payload,analysis)::text,'UTF8')),'hex'))"""


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                    separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def utc_time(value):
    instant = datetime.fromisoformat(value.replace("Z", "+00:00")) if isinstance(value, str) else value
    if not isinstance(instant, datetime) or instant.tzinfo is None:
        raise ValueError("analysis_at must include a timezone")
    return instant.astimezone(timezone.utc).isoformat()


def begin_analysis(conn, job_id=None):
    """Capture server request order BEFORE analysis. Wall-clock ties never overwrite.

    Queued executions use the job's immutable creation time, not its finish time.
    Direct callers must retain this token for retries of the same execution.
    """
    if job_id is not None:
        row = conn.execute("SELECT created_at FROM ops.jobs WHERE id=%s", (job_id,)).fetchone()
        if row is None:
            raise KeyError(job_id)
        return {"id": str(UUID(str(job_id))), "requested_at": utc_time(row[0])}
    return {"id": str(uuid4()), "requested_at": utc_time(
        conn.execute("SELECT clock_timestamp()").fetchone()[0])}


def lock_judgment(conn, target_type, parent_id, rule_version, *, shared=False):
    """Also protects the absence of a judgment during mapping publication."""
    parent_id = str(UUID(str(parent_id)))
    function = "pg_advisory_xact_lock_shared" if shared else "pg_advisory_xact_lock"
    conn.execute(f"SELECT {function}(hashtextextended(%s,0))",
                 (f"sade.sensitive:{target_type}:{parent_id}:{rule_version}",))


def save_result(conn, parent_id, report, rules, payload, *, target_type="code_inventory", job_id=None,
                execution=None):
    """Upsert a typed target's judgment, without committing a job finish callback."""
    if report["rules_version"] != digest(rules):
        raise ValueError("Rules snapshot does not match rules_version")
    if target_type == "code_inventory":
        parent = conn.execute(
            "SELECT source_ref, scan_status FROM staging.code_inventory WHERE id=%s FOR SHARE",
            (parent_id,)).fetchone()
    elif target_type == "openapi_spec":
        parent = conn.execute(
            "SELECT source_ref, NULL FROM staging.openapi_spec WHERE id=%s AND source='upload' FOR SHARE",
            (parent_id,)).fetchone()
    else:
        raise ValueError("Unsupported sensitive target_type")
    if parent is None:
        raise KeyError(parent_id)
    if parent[1] == "failed" and report["status"] != "failed":
        raise ValueError("A failed scan cannot have successful classification")
    # Serialize even the first insert for this typed target/rule. No schema or
    # historical data changes are needed for execution metadata.
    lock_judgment(conn, target_type, parent_id, report["rules_version"])
    execution = begin_analysis(conn, job_id) if job_id is not None else execution
    previous = conn.execute(
        "SELECT id,status,analysis,payload FROM staging.sensitive_result "
        "WHERE target_type=%s AND parent_id=%s AND rule_version=%s FOR UPDATE",
        (target_type, parent_id, report["rules_version"])).fetchone()
    if previous:
        old_execution = previous[2].get("execution")
        if execution and old_execution and execution["id"] == old_execution["id"]:
            if (previous[2].get("report") != report or previous[2].get("rules") != rules
                    or previous[3] != payload):
                raise ValueError("The same execution cannot publish different judgments")
            return str(previous[0])
        if report["status"] == "failed" and previous[1] == "done":
            return str(previous[0])  # A failed reanalysis cannot erase usable evidence.
        if not execution or not old_execution:
            raise ValueError("Existing judgment has no comparable execution order; explicit review required")
        if datetime.fromisoformat(utc_time(execution["requested_at"])) <= datetime.fromisoformat(utc_time(old_execution["requested_at"])):
            return str(previous[0])
    analysis = dict(report=report, rules=rules, **({"execution": execution} if execution else {}))
    analysis["fingerprint"] = digest(dict(analysis=analysis, payload=payload))
    row = conn.execute(
        """INSERT INTO staging.sensitive_result
           (job_id, source_ref, rule_version, target_type, parent_id, status, payload, analysis)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
           ON CONFLICT (target_type, parent_id, rule_version) DO UPDATE SET
             job_id=EXCLUDED.job_id, source_ref=EXCLUDED.source_ref,
             status=EXCLUDED.status, payload=EXCLUDED.payload, analysis=EXCLUDED.analysis,
             created_at=now()
           RETURNING id""",
        (job_id, Jsonb(parent[0]), report["rules_version"], target_type, parent_id,
         "failed" if report["status"] == "failed" else "done",
         Jsonb(payload), Jsonb(analysis))).fetchone()
    return str(row[0])


def read_bundle(conn, parent_id, *, lock=False):
    """Choose an Inventory row first, then load only its scan's artifacts."""
    inv = conn.execute(
        'SELECT scan_id, "commit", scan_status, payload FROM staging.code_inventory WHERE id=%s'
        + (' FOR SHARE' if lock else ''),
        (parent_id,)).fetchone()
    if inv is None:
        raise KeyError(parent_id)
    scan_id, commit, scan_status, inventory = inv

    def checked(row, *, generated=False):
        row_commit, row_status, payload = row
        metadata = payload["x-sade"] if generated else payload
        if (metadata["scan"]["id"] != scan_id or metadata["repo"] != inventory["repo"]
                or row_commit != commit or metadata["repo"]["commit"] != commit
                or metadata["scan"]["status"] != row_status):
            raise ValueError("Staged artifact metadata does not match the selected scan")
        return payload

    checked((commit, scan_status, inventory))
    flow = conn.execute(
        'SELECT "commit", scan_status, payload FROM staging.code_flow WHERE scan_id=%s'
        + (' FOR SHARE' if lock else ''),
        (scan_id,)).fetchone()
    if flow is None:
        raise ValueError("Staged scan is missing code_flow")
    specs = {}
    for service, spec_commit, spec_status, payload in conn.execute(
        '''SELECT service, "commit", scan_status, payload FROM staging.openapi_spec
           WHERE scan_id=%s AND source='generated' ''' + (' FOR SHARE' if lock else ''), (scan_id,)):
        if payload["info"]["title"] != service:
            raise ValueError("Staged OpenAPI service does not match its payload")
        specs[service] = checked((spec_commit, spec_status, payload), generated=True)
    expected = {a["service"]["name"] for a in inventory["apis"]
                if a["method"] in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
                and a["path"] is not None}
    if scan_status != "failed" and expected - specs.keys():
        raise ValueError("Staged scan is missing generated OpenAPI")
    return dict(inventory=inventory, flow=checked(flow), openapi=specs)


def read_uploaded_spec(conn, parent_id, *, lock=False):
    """Read one immutable upload revision; no scan identity is synthesized."""
    row = conn.execute('SELECT service,payload,logical_spec_id,original_bytes,original_sha256,conversion_status '
        "FROM staging.openapi_spec WHERE id=%s AND source='upload' AND status='scanned'"
        + (' FOR SHARE' if lock else ''), (parent_id,)).fetchone()
    if row is None:
        raise KeyError(parent_id)
    service, document, logical_id, raw, sha, status = row
    if not service or status not in (None, 'converted'):
        raise ValueError('Upload is not ready for classification')
    if raw is not None and hashlib.sha256(raw).hexdigest() != sha:
        raise ValueError('Upload original SHA-256 does not match')
    return dict(service=service, document=document, logical_id=str(logical_id) if logical_id else None,
                original_bytes=raw, original_sha256=sha, conversion_status=status)


def read_analysis(conn, result_id):
    row = conn.execute(
        "SELECT target_type, parent_id, analysis, payload FROM staging.sensitive_result WHERE id=%s",
        (result_id,)).fetchone()
    if row is None:
        raise KeyError(result_id)
    target_type, parent_id, analysis, payload = row
    result = {**analysis["report"], "rules": analysis["rules"], "payload": payload,
              "target_type": target_type, "parent_id": str(parent_id)}
    if target_type == "code_inventory":
        result["bundle"] = read_bundle(conn, parent_id)
    elif target_type == "openapi_spec":
        target = conn.execute(
            "SELECT payload FROM staging.openapi_spec WHERE id=%s AND source='upload'", (parent_id,)).fetchone()
        if target is None:
            raise KeyError(parent_id)
        result["openapi"] = target[0]
    else:
        raise ValueError("Unsupported sensitive target_type")
    return result
