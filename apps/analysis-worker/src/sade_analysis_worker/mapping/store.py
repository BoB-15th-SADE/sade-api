"""Writing a mapping run to the result tables (postgres_tables.md chapter 3).

    1. `run` row as `running` (own transaction, so it stays even if the rest fails)
    2. build the results
    3. one transaction: `inventory`, `service`, `flow` rows, run `done`, and the latest switch
    4. on any error: run `failed`; the latest run is not touched

A run takes over as latest only if it started no earlier than the current latest run: a run that
started earlier read older inputs, so finishing late must not replace newer results. It is still
stored as `done` and can be read by its run_id.
"""

import json
import ipaddress
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

import psycopg
from sade_common import mapping_jobs, notification_events
from sade_common.api_owners import automatic_assignment

from .model import Json, OriginAddress
from .priority import RULE_VERSION

# ops.settings version 1 (db/postgres/migrations/202611061005_ops_settings.sql)
DEFAULT_SETTINGS: Json = {
    "internal_networks": [],
    "partner_ips": [],
    "service_aliases": [],
    "gateway_rules": [],
    "context_paths": [],
    "address_services": [],
    "zombie_min_observation_days": 0,
}
LATEST_LOCK = "sade.result.run.latest"


def new_run_id() -> str:
    return f"run-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"


def read_settings(conn: psycopg.Connection) -> tuple[Json, int | None]:
    """(current ops.settings payload, version). Defaults and None when the table or its rows are missing."""
    with conn.transaction():
        if conn.execute("SELECT to_regclass('ops.settings')").fetchone()[0] is None:
            return dict(DEFAULT_SETTINGS), None
        row = conn.execute("SELECT version, payload FROM ops.settings ORDER BY version DESC LIMIT 1").fetchone()
    if row is None:
        return dict(DEFAULT_SETTINGS), None
    return {**DEFAULT_SETTINGS, **row[1]}, row[0]


def read_data_types(conn: psycopg.Connection) -> tuple[Json | None, int | None]:
    """(payload saved on the Data Types screen, ops.sensitive_rules version). None and None when the table or its rows
    are missing: the built-in rules and default impacts apply."""
    with conn.transaction():
        if conn.execute("SELECT to_regclass('ops.sensitive_rules')").fetchone()[0] is None:
            return None, None
        row = conn.execute("SELECT version, payload FROM ops.sensitive_rules ORDER BY version DESC LIMIT 1").fetchone()
    if row is None:
        return None, None
    return row[1], row[0]


def inventory_row(run_id: str, api: Json) -> tuple[Any, ...]:
    """Search columns copied out of one `sade.apis` element, then the element itself."""
    labels = api["sade.sensitive_labels"]
    usage = api["sade.usage"]
    base_urls = api["sade.base_urls"]
    return (
        run_id,
        api["sade.api_key"],
        api["sade.service"],
        api["http.request.method"],
        api["sade.path_template"],
        api["sade.status"],
        bool(labels),
        usage["calls"],
        usage["last_seen"],
        api["sade.exposure"],
        api["sade.reachable"],
        api["sade.gateway_bypass"],
        api["sade.external"],
        api["sade.access"]["auth_summary"],
        len(labels),
        base_urls[0]["url"] if base_urls else None,
        (api.get("sade.priority") or {}).get("grade"),
        (api.get("sade.priority") or {}).get("status", "unassessed"),
        json.dumps(api, ensure_ascii=False),
    )


def start_run(conn: psycopg.Connection, run_id: str, used: Json, settings_version: int | None, log_window: Json | None,
              rule_version: str | None = None, *, priority_rule_version: str | None = None) -> None:
    with conn.transaction():
        conn.execute(
            "INSERT INTO result.run (run_id, inputs, rule_version, settings_version, log_window, priority_rule_version, status)"
            " VALUES (%s, %s::jsonb, %s, %s, %s::jsonb, %s, 'running')",
            (run_id, json.dumps(used), rule_version, str(settings_version) if settings_version is not None else None, json.dumps(log_window) if log_window else None, priority_rule_version),
        )


def _save_client_ips(conn, run_id, flow, rows):
    """Flush at most 1000 rows at a time, then verify the immutable graph manifest before publishing."""
    nodes = {n["id"]: n for n in flow["nodes"] if n["type"] == "clients"}
    totals = dict.fromkeys(nodes, 0)
    for edge in flow["edges"]:
        if edge["source"] in nodes:
            if type(edge["count"]) is not int or edge["count"] < 0:
                raise ValueError("Invalid client root total")
            totals[edge["source"]] += edge["count"]
    manifests = {}
    for node_id, node in nodes.items():
        snapshot = (node.get("client_origin") or {}).get("ip_snapshot")
        if snapshot is None:
            continue  # old payload, no claimed index
        if (not isinstance(snapshot, dict) or set(snapshot) != {
                "status", "total", "unattributed_count", "reanalysis_required"}
                or snapshot["status"] not in {"complete", "capped", "legacy", "not_available"}):
            raise ValueError("Invalid client IP snapshot manifest")
        status = snapshot["status"]
        unattributed = snapshot["unattributed_count"]
        if unattributed is not None and (type(unattributed) is not int or unattributed < 0):
            raise ValueError("Invalid unattributed client count")
        if status in {"complete", "capped"}:
            if (rows is None or type(snapshot["total"]) is not int or snapshot["total"] < 0
                    or type(snapshot["unattributed_count"]) is not int or snapshot["unattributed_count"] < 0
                    or snapshot["reanalysis_required"] is not (status == "capped")):
                raise ValueError("Client IP snapshot requires collected rows and exact totals")
            origin = node["client_origin"]
            if status != ("complete" if origin["complete"] else "capped"):
                raise ValueError("Client IP snapshot coverage disagrees with origin provenance")
        elif snapshot["total"] is not None:
            raise ValueError("Unavailable client IP snapshot cannot claim a total")
        manifests[node_id] = snapshot

    indexed_nodes = [node_id for node_id, snapshot in manifests.items() if snapshot["status"] in {"complete", "capped"}]
    if indexed_nodes:
        version = conn.execute("SELECT settings_version FROM result.run WHERE run_id=%s", (run_id,)).fetchone()[0]
        if any(str(nodes[node_id]["client_origin"]["settings_version"]) != str(version) for node_id in indexed_nodes):
            raise ValueError("Client IP snapshot settings differ from the mapping run")

    if rows is not None:
        sql = ("INSERT INTO result.flow_client_ip (run_id,node_id,ip,count) VALUES (%s,%s,%s::inet,%s)"
               " ON CONFLICT (run_id,node_id,ip) DO UPDATE SET count = result.flow_client_ip.count + EXCLUDED.count")
        with conn.cursor() as cur:
            batch = []
            for row in rows:
                node_id, ip, count = row
                if (node_id not in nodes or manifests.get(node_id, {}).get("status") not in {"complete", "capped"}
                        or not isinstance(ip, str) or "%" in ip or type(count) is not int or count <= 0):
                    raise ValueError("Invalid collected client IP row")
                if str(ipaddress.ip_address(ip)) != ip:
                    raise ValueError("Collected client IP must be canonical")
                batch.append((run_id, node_id, ip, count))
                if len(batch) == 1000:
                    cur.executemany(sql, batch)
                    batch = []
            if batch:
                cur.executemany(sql, batch)
        stats = {node_id: (total, count) for node_id, total, count in conn.execute(
            "SELECT node_id,count(*),sum(count) FROM result.flow_client_ip WHERE run_id=%s GROUP BY node_id",
            (run_id,))}
    else:
        stats = {}
    for node_id, snapshot in manifests.items():
        total, indexed_calls = stats.get(node_id, (0, 0))
        if snapshot["status"] in {"complete", "capped"}:
            if total != snapshot["total"] or indexed_calls + snapshot["unattributed_count"] != totals[node_id]:
                raise ValueError("Client IP snapshot disagrees with the stored root totals")
            known = nodes[node_id]["client_origin"]["ip_count"]
            if known is not None and known != total:
                raise ValueError("Client IP snapshot distinct count disagrees with the origin")
        elif total or (snapshot["unattributed_count"] is not None and
                       snapshot["unattributed_count"] != totals[node_id]):
            raise ValueError("Unavailable client IP snapshot disagrees with root totals")


# found_at is the run's start, so a run that finishes after a newer one does not move the found times or the names.
HISTORY_UPSERT = (
    "INSERT INTO ops.api_history AS h (api_key, service, method, path_template, first_found_at, last_found_at,"
    " first_called_at, last_called_at, last_run_id)"
    " SELECT %s, %s, %s, %s, r.started_at, r.started_at, %s, %s, r.run_id FROM result.run r WHERE r.run_id = %s"
    " ON CONFLICT (api_key) DO UPDATE SET"
    " service = CASE WHEN EXCLUDED.last_found_at >= h.last_found_at THEN EXCLUDED.service ELSE h.service END,"
    " method = CASE WHEN EXCLUDED.last_found_at >= h.last_found_at THEN EXCLUDED.method ELSE h.method END,"
    " path_template = CASE WHEN EXCLUDED.last_found_at >= h.last_found_at THEN EXCLUDED.path_template"
    " ELSE h.path_template END,"
    " last_run_id = CASE WHEN EXCLUDED.last_found_at >= h.last_found_at THEN EXCLUDED.last_run_id ELSE h.last_run_id END,"
    " first_found_at = LEAST(h.first_found_at, EXCLUDED.first_found_at),"
    " last_found_at = GREATEST(h.last_found_at, EXCLUDED.last_found_at),"
    # LEAST and GREATEST skip NULL: a run without logs, or without a call of this API, keeps the known call times.
    " first_called_at = LEAST(h.first_called_at, EXCLUDED.first_called_at),"
    " last_called_at = GREATEST(h.last_called_at, EXCLUDED.last_called_at)"
)


def _call_times(api: Json) -> tuple[str | None, str | None]:
    usage = api.get("sade.usage") or {}
    if not usage.get("calls"):
        return None, None
    return usage.get("first_seen") or None, usage.get("last_seen") or None


def save_history(conn: psycopg.Connection, run_id: str, inventory: Json) -> None:
    """Upserts ops.api_history for the APIs of this run (postgres_tables.md 4장, #87). Rows are never deleted, so the
    first time an API was found and its last call stay after later runs and after the logs are gone."""
    with conn.cursor() as cur:
        cur.executemany(HISTORY_UPSERT, [
            (api["sade.api_key"], api["sade.service"], api["http.request.method"], api["sade.path_template"],
             *_call_times(api), run_id)
            for api in inventory["sade.apis"]
        ])


OWNER_UPSERT = (
    "INSERT INTO ops.api_owners AS current (api_key,owners,source) VALUES (%s,%s,%s)"
    " ON CONFLICT (api_key) DO UPDATE SET owners=EXCLUDED.owners,source=EXCLUDED.source,"
    " version=current.version+1,updated_at=now()"
    " WHERE current.source<>'manual' AND (current.owners IS DISTINCT FROM EXCLUDED.owners"
    " OR current.source IS DISTINCT FROM EXCLUDED.source)"
)


def save_owners(conn: psycopg.Connection, inventory: Json) -> None:
    """Refresh automatic owners from code scans, preserving manual assignments."""
    rows = []
    for api in inventory["sade.apis"]:
        code = api.get("sade.code") or {}
        assignment = automatic_assignment(code)
        if assignment is not None:
            rows.append((api["sade.api_key"], *assignment))
    if rows:
        with conn.cursor() as cur:
            cur.executemany(OWNER_UPSERT, rows)


def _validate_assessment(priority):
    a = priority["assessment"]
    ladder = priority["rule_version"] == "api-priority-v5"
    required = {"impact", "reachability", "matrix_rank", "applied_rules", "unknowns", "evidence",
                "auth_conflict_direction", "management", "sort", "sensitive_response", "code_anonymous",
                "spec_anonymous", "environment", "deployment_version"}
    sort_keys = {"db_write", "calls", "dependency_count", "last_called_at"}
    if ladder:
        required.update(("data_level", "sensitive_write", "checks"))
        sort_keys.update(("o_event_count", "o_last_seen_at", "evidence_basis"))
    if (not isinstance(a, dict) or set(a) != required or a["impact"] not in ("high", "medium", "low", "unknown")
            or a["reachability"] not in ("public", "partner", "unknown")
            or a["auth_conflict_direction"] not in (None, "code_stricter", "code_weaker")
            or any(x is not None and not isinstance(x, str) for x in (a["environment"], a["deployment_version"]))
            or a["applied_rules"] != priority["matched_rules"] or a["unknowns"] != priority["missing_inputs"]
            or not isinstance(a["sensitive_response"], list) or not set(a["sensitive_response"]) <= {"declared", "observed"}
            or not isinstance(a["management"], dict) or set(a["management"]) != {"registration_gap", "field_mismatch"}
            or not isinstance(a["sort"], dict) or set(a["sort"]) != sort_keys):
        raise ValueError("Invalid priority assessment fields")
    sort = a["sort"]
    flags = [a["code_anonymous"], a["spec_anonymous"], sort["db_write"], *a["management"].values()]
    if (not ladder and sort["db_write"] is False) or any(v is not None and type(v) is not bool for v in flags):
        raise ValueError("Invalid priority assessment boolean")
    counts = [sort["calls"], sort["dependency_count"]]
    if ladder:
        checks = a["checks"]
        if (a["data_level"] not in ("high", "medium", "none", "unknown")
                or (a["sensitive_write"] is not True and a["sensitive_write"] is not None)
                or a["matrix_rank"] is not None or not isinstance(checks, list)
                or any(not isinstance(c, dict) or set(c) != {"code", "status", "reason"}
                       or c["status"] not in ("confirmed", "not_applicable", "unknown")
                       or any(not isinstance(c[k], str) or not c[k].strip() for k in ("code", "reason")) for c in checks)
                or len({c["code"] for c in checks}) != len(checks)
                or sort["evidence_basis"] not in (None, "observation", "declaration", "inference")):
            raise ValueError("Invalid ladder assessment")
        data = a["data_level"]
        linked = a["sensitive_write"] is True
        expected_impact = "high" if linked else {"none":"low", "medium":"medium", "high":"high", "unknown":"unknown"}[data]
        if (a["impact"] != expected_impact or linked and (data not in ("high", "medium") or sort["db_write"] is not True)):
            raise ValueError("Ladder impact differs from data and linked write evidence")
        counts.append(sort["o_event_count"])
        if any(sort[k] is not None for k in ("o_event_count", "o_last_seen_at")):
            from .priority_v4 import comparable_sort_usage
            if (priority["grade"] != "P1" or sort["o_event_count"] == 0 or
                    (sort["o_event_count"], sort["o_last_seen_at"]) != comparable_sort_usage(
                        priority["quality"]["log_window"], sort["o_event_count"], sort["o_last_seen_at"])):
                raise ValueError("Unqualified ladder observation summary")
    if any(v is not None and (type(v) is not int or v < 0) for v in counts):
        raise ValueError("Invalid priority count")
    if sort["last_called_at"] is not None and (not isinstance(sort["last_called_at"], str)
            or datetime.fromisoformat(sort["last_called_at"]).tzinfo is None):
        raise ValueError("Invalid priority call timestamp")
    if any(v is not None for v in (sort["calls"], sort["last_called_at"])):
        from .priority_v4 import comparable_sort_usage
        expected = comparable_sort_usage(priority["quality"]["log_window"], priority["reference"]["calls"],
                                         priority["reference"]["last_called_at"])
        if (sort["calls"], sort["last_called_at"]) != expected:
            raise ValueError("Priority sort differs from the run usage snapshot")


def _validate_priorities(conn, run_id, inventory):
    """Reject incompatible new writers before any results/history/latest are published."""
    version, settings, window, started = conn.execute(
        "SELECT priority_rule_version,settings_version,log_window,started_at FROM result.run WHERE run_id=%s", (run_id,)).fetchone()
    window = window or {"from": None, "to": None}
    history = dict(conn.execute("SELECT api_key,first_found_at FROM ops.api_history WHERE api_key=ANY(%s)",
        ([api["sade.api_key"] for api in inventory["sade.apis"]],)).fetchall())
    required = {"grade", "status", "provisional", "rule_version", "evidence_version", "matched_rules",
                "signals", "context", "quality", "reference", "evidence", "reasons", "missing_inputs"}
    for api in inventory["sade.apis"]:
        priority = api.get("sade.priority")
        if priority is None:
            if version in ("api-priority-v4", "api-priority-v5"):
                raise ValueError("A priority run must assess every inventory row")
            continue  # Historical writer without a priority contract.
        if not isinstance(priority, dict) or set(priority) != required | {"assessment"} or priority["rule_version"] != version or version not in ("api-priority-v4", "api-priority-v5"):
            raise ValueError("Priority payload and run rule version disagree")
        if type(priority["provisional"]) is not bool or any(not isinstance(priority[k], list) or
                any(not isinstance(v, str) for v in priority[k]) or len(priority[k]) != len(set(priority[k]))
                for k in ("matched_rules", "missing_inputs")):
            raise ValueError("Invalid priority state metadata")
        if priority["quality"]["settings_version"] != settings or priority["quality"]["log_window"] != window:
            raise ValueError("Priority settings/window differ from the run snapshot")
        _validate_assessment(priority)
        if any(priority["signals"][key] is True for key in ("O", "U")) and priority["signals"]["S"] is not True:
            raise ValueError("Positive credential/observation has no sensitive signal")
        if version == "api-priority-v5":
            from .priority_v5 import evaluate_priority_v5
            checked = evaluate_priority_v5(priority)
            if (checked["assessment"]["sort"] != priority["assessment"]["sort"]
                    or checked["reasons"] != priority["reasons"]):
                raise ValueError("Ladder reasons or sort differ from the winning evidence")
        else:
            from .priority_v4 import evaluate_priority_v4
            checked = evaluate_priority_v4(priority)
        if checked["assessment"]["matrix_rank"] != priority["assessment"]["matrix_rank"]:
            raise ValueError("Matrix cell differs from the stored facts")
        if any(checked[key] != priority[key] for key in ("grade", "status", "provisional", "matched_rules", "evidence_version")):
            raise ValueError("Priority publication differs from its normalized facts")
        ids = [item["id"] for item in priority["evidence"]]
        evidence_keys = {"id", "signal", "value", "source", "kind", "input_ref", "pointer", "api_key", "window",
                         "point", "request", "type_id", "location", "code", "credential_kind", "value_present", "context_confirmed"}
        from .priority import SIGNALS, CONTEXT
        for item in priority["evidence"]:
            if (set(item) != evidence_keys or item["signal"] not in (*SIGNALS, *CONTEXT)
                    or item["value"] is not None and type(item["value"]) is not bool
                    or item["source"] not in {"code", "spec", "log", "mapping"}
                    or item["kind"] not in {"declaration", "observation", "inference"}
                    or item["input_ref"] is not None and item["input_ref"] not in priority["quality"]["input_refs"]):
                raise ValueError("Invalid priority evidence contract")
        if len(ids) != len(set(ids)) or any(item["api_key"] != api["sade.api_key"] or item["window"] != window for item in priority["evidence"]):
            raise ValueError("Priority evidence identity/scope mismatch")
        assessment = priority["assessment"]
        if (assessment["applied_rules"] != priority["matched_rules"]
                or not set(assessment["evidence"]) <= set(ids)):
            raise ValueError("Invalid priority assessment references")
        if any(not set(reason["evidence_ids"]) <= set(ids) for reason in priority["reasons"]):
            raise ValueError("Unresolved priority evidence reference")
        if any(priority["signals"][signal] is True and not any(e["signal"] == signal and e["value"] is True for e in priority["evidence"])
                for signal in SIGNALS):
            raise ValueError("Positive priority signal has no supporting evidence")
        if priority["reference"]["calls"] != api["sade.usage"]["calls"] or priority["reference"]["last_called_at"] != api["sade.usage"]["last_seen"]:
            raise ValueError("Priority reference differs from the run usage snapshot")
        # Reference metadata is pinned here, never used by the pure grade evaluator.
        priority["reference"]["first_found_at"] = min(started, history.get(api["sade.api_key"], started)).isoformat()


def save_results(conn: psycopg.Connection, run_id: str, inventory: Json, flow: Json, before_save=None,
                 *, origin_address_rows: Iterable[OriginAddress] | None = None) -> bool:
    """Stores the rows and finishes the run in one transaction. Returns whether the run became latest."""
    with conn.transaction():
        # Queue publication already holds this lock. Every other publisher must
        # follow the same inputs -> latest order before rechecking its snapshot.
        mapping_jobs.lock_inputs(conn)
        conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (LATEST_LOCK,))
        if before_save is not None:
            before_save(conn)
        _validate_priorities(conn, run_id, inventory)
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO result.inventory (run_id, api_key, service, method, path_template, status, has_sensitive,"
                " calls, last_seen, exposure, reachable, gateway_bypass, external, auth_summary, sensitive_count, base_url,"
                " priority_grade, priority_status, payload) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)",
                [inventory_row(run_id, api) for api in inventory["sade.apis"]],
            )
            cur.executemany(
                "INSERT INTO result.service (run_id, service, payload) VALUES (%s, %s, %s::jsonb)",
                [(run_id, s["sade.service"], json.dumps(s, ensure_ascii=False)) for s in inventory["sade.services"]],
            )
        conn.execute("INSERT INTO result.flow (run_id, payload) VALUES (%s, %s::jsonb)", (run_id, json.dumps(flow, ensure_ascii=False)))
        _save_client_ips(conn, run_id, flow, origin_address_rows)
        save_history(conn, run_id, inventory)
        newer = conn.execute(
            "SELECT 1 FROM result.run latest, result.run mine"
            " WHERE latest.is_latest AND mine.run_id = %s AND latest.started_at > mine.started_at",
            (run_id,),
        ).fetchone()
        take_over = newer is None
        if take_over:
            save_owners(conn, inventory)
            notification_events.enqueue_new_p1(conn, run_id)
            conn.execute("UPDATE result.run SET is_latest = false WHERE is_latest")
        updated = conn.execute(
            "UPDATE result.run SET status = 'done', is_latest = %s, finished_at = now() WHERE run_id = %s AND status = 'running'",
            (take_over, run_id),
        ).rowcount
        if updated != 1:
            raise RuntimeError(f"run {run_id} is no longer running")
    return take_over


def fail_run(conn: psycopg.Connection, run_id: str) -> None:
    with conn.transaction():
        conn.execute("UPDATE result.run SET status = 'failed', finished_at = now() WHERE run_id = %s AND status = 'running'", (run_id,))


def run_mapping(
    conn: psycopg.Connection,
    run_id: str,
    used: Json,
    settings_version: int | None,
    log_window: Json | None,
    build: Callable[[], tuple[Json, Json]],
    *, rule_version: str | None = None, priority_rule_version: str | None = RULE_VERSION, before_save=None,
    origin_address_rows: Iterable[OriginAddress] | None = None,
) -> bool:
    """Runs steps 1-4 above. `build` returns (result_inventory, result_flow). Re-raises the error after marking `failed`."""
    start_run(conn, run_id, used, settings_version, log_window, rule_version, priority_rule_version=priority_rule_version)
    try:
        inventory, flow = build()
        return save_results(conn, run_id, inventory, flow, before_save, origin_address_rows=origin_address_rows)
    except BaseException:
        if conn.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
            conn.rollback()
        fail_run(conn, run_id)
        raise
