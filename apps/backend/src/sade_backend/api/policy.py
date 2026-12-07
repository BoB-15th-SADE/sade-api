"""Policy tab and Overview APIs (contract v0, api.md 3-3장).

Data Types  GET, PUT /rules/sensitive, POST /rules/sensitive/test
Scope       POST /settings/scope/test (the networks stay in GET, PATCH /settings)
Policies    GET /policies, PUT /policies/{id}, POST /policies/validate, POST /policies/run, GET /policies/checks
Findings    GET /findings, PATCH /findings/{id} (stored in ops.findings by each evaluation)
Overview    GET /overview/policy-summary (findings), GET /calls/timeline (ClickHouse sade.logs)
"""

import logging
import math
import urllib.error
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Path, Query, Response

from sade_common import clickhouse, sensitive

from sade_backend import cursor as cursors
from sade_backend import db, problems
from sade_backend import api_ref as api_refs
from sade_backend.policy_models import (
    SEVERITIES,
    Finding,
    FindingPage,
    FindingPatch,
    FindingSort,
    PolicyChecks,
    PolicySummary,
    PolicyItem,
    PolicyList,
    PolicyPut,
    PolicyRunOut,
    PolicyValidateIn,
    PolicyValidateOut,
    RuleTestIn,
    RuleTestOut,
    ScopeDefaults,
    ScopeTestIn,
    ScopeTestOut,
    Lang,
    RulesSaved,
    RulesView,
    SensitiveRulesApplied,
    SensitiveRulesPut,
    Severity,
    Timeline,
    TopApis,
    TrafficByScope,
)
from sade_backend.api import logs
from sade_backend.problems import ProblemException
from sade_backend.services import policy_engine as engine
from sade_backend.services import recompute
from sade_backend.services import results
from sade_backend.services import settings as settings_service

router = APIRouter(tags=["policy"])
log = logging.getLogger(__name__)

LangQuery = Annotated[Lang, Query(description="Language of names and descriptions; missing Korean falls back to English")]


def _invalid(e: engine.InputError) -> ProblemException:
    return ProblemException(422, str(e), errors=[{"loc": e.loc, "msg": str(e)}])


def _conflict(e: settings_service.VersionConflict) -> ProblemException:
    detail = (f"base_version {e.base_version} is not the current version {e.current}" if e.current is not None
              else f"another change from base_version {e.base_version} was saved first")
    return ProblemException(409, detail, errors=[{"loc": ["body", "base_version"], "msg": detail}])


# ---- Data Types


@router.get("/rules/sensitive", response_model=RulesView)
def get_sensitive_rules() -> dict[str, Any]:
    """The 19 built-in data types with their built-in rules, plus the custom rules people added."""
    with db.connection() as conn:
        return engine.catalog(*engine.current_rules(conn))


@router.put("/rules/sensitive", response_model=RulesSaved,
            responses={202: {"model": RulesSaved}, **problems.responses(409, 422)})
def put_sensitive_rules(body: SensitiveRulesPut, response: Response) -> dict[str, Any]:
    """Store the enabled types, the whole custom rule list and the data impacts as a new version. `base_version` must
    be current. `impacts` left out keeps the stored impacts; `{}` resets every type to its default impact.

    When the detection rules change (enabled types or custom rules, the same hash as sensitive.effective().version),
    one `sensitive_classify` job is queued in the same transaction for each code scan and uploaded spec the mapping
    reads (`jobs`; 202 when there is one). Saving again before they start adds no more (jobs.md dedupe keys).
    The same happens when the rules did not change but the code_scan classification is pending (failed, missing or
    done with other rules), so any save re-runs it.
    Each finished classification queues `mapping`, which recomputes priorities. When only the impacts change, or
    there is nothing to classify (logs only), `mapping` is queued directly (also 202). Otherwise a save that
    changes nothing queues nothing.
    """
    try:
        payload = engine.clean_rules(body.enabled_types, [r.model_dump() for r in body.custom_rules],
                                     body.impacts or {}, {rid: change.model_dump(exclude_unset=True)
                                                         for rid, change in (body.builtin_overrides or {}).items()})
    except engine.InputError as e:
        raise _invalid(e) from None
    try:
        with db.connection() as conn:
            # The mapping holds this lock and then reads the rules; taking it first keeps the order the same.
            recompute.lock_inputs(conn)
            _, before = engine.current_rules(conn)
            if body.impacts is None:
                payload = keep_impacts(payload, before)
            if body.builtin_overrides is None and before.get("builtin_overrides"):
                payload["builtin_overrides"] = before["builtin_overrides"]
            saved = engine.catalog(*engine.save_rules(conn, body.base_version, payload))
            new_rules = sensitive.effective(payload).version
            rules_changed = sensitive.effective(before).version != new_rules
            impacts_changed = sensitive.impact_overrides(before) != sensitive.impact_overrides(payload)
            # A failed, missing or stale classification (e.g. built-in rules changed on deploy) is re-run too; one
            # already queued is coalesced by its dedupe key.
            reclassify = rules_changed or recompute.code_scan_applied(conn, new_rules)["state"] == "pending"
            queued = recompute.request_classify(conn) if reclassify else []
            remapping = not queued and impacts_changed and recompute.request_mapping(conn)
    except settings_service.VersionConflict as e:
        raise _conflict(e) from None
    # CSV uploads read the saved rules on each upload. Syslog and Kafka run them as VRL in their mapping transforms,
    # so those are written again (vector reloads them). A failure here leaves the old transform: GET .../applied shows
    # it as pending, and the next connection change or backend start writes it.
    try:
        logs.apply_saved_sources()
    except Exception:  # noqa: BLE001  the rules are saved either way
        log.exception("could not rewrite the stream transforms after saving Data Types rules")
    if queued or remapping:
        response.status_code = 202
    return {**saved, "jobs": queued}


def keep_impacts(payload: dict[str, Any], before: dict[str, Any]) -> dict[str, Any]:
    """payload with the impacts stored in `before` (a PUT that leaves `impacts` out keeps them)."""
    kept = {k: v for k, v in payload.items() if k != "impacts"}
    stored = sensitive.impact_overrides(before)
    if stored:
        kept["impacts"] = stored
    return kept


@router.get("/rules/sensitive/applied", response_model=SensitiveRulesApplied)
def get_sensitive_rules_applied() -> dict[str, Any]:
    """Which version of the saved rules each engine applies (sade_common.sensitive)."""
    with db.connection() as conn:
        version, payload = engine.current_rules(conn)
        rules = sensitive.effective(payload)
        # code and spec classifications: the rules each latest job recorded (services/recompute.py)
        code_scan = recompute.code_scan_applied(conn, rules.version)
    engines = [
        # CSV uploads read the saved rules each time
        {"engine": "csv_upload", "state": "synced", "version": rules.version},
    ]
    for source, applied in logs.stream_rules_versions().items():
        state = "not_written" if applied is None else "synced" if applied == rules.version else "pending"
        engines.append({"engine": source, "state": state, "version": applied})
    engines.append(code_scan)
    return {"rules_version": version, "current": rules.version, "engines": engines, "skipped": list(rules.skipped)}


@router.post("/rules/sensitive/test", response_model=RuleTestOut, responses=problems.responses(422))
def test_sensitive_rule(body: RuleTestIn) -> dict[str, Any]:
    """Try one rule on a sample. Nothing is stored. A pattern outside the safe grammar is 422."""
    try:
        return engine.rule_test(body.mode, body.names, body.pattern, body.sample, body.builtin_rule_id)
    except engine.InputError as e:
        raise _invalid(e) from None


# ---- Access Scope


@router.post("/settings/scope/test", response_model=ScopeTestOut, responses=problems.responses(422))
def test_scope(body: ScopeTestIn) -> dict[str, Any]:
    """Which scope one source address falls in under the current internal_networks and partner_ips."""
    with db.connection() as conn:
        current = settings_service.current(conn)
    try:
        return engine.scope_test(current, body.client_ip, body.forwarded_for)
    except engine.InputError as e:
        raise _invalid(e) from None


@router.get("/settings/scope/defaults", response_model=ScopeDefaults)
def scope_defaults() -> dict[str, Any]:
    """The private ranges counted as internal while settings internal_networks is empty (the same defaults as the
    mapper, mapping/exposure.py). `applied`: whether they are in use now."""
    with db.connection() as conn:
        current = settings_service.current(conn)
    return {"default_internal_networks": list(engine.DEFAULT_INTERNAL), "applied": not current.get("internal_networks")}


# ---- Policies


def _item(p: dict[str, Any]) -> dict[str, Any]:
    return {k: p[k] for k in PolicyItem.model_fields}


@router.get("/policies", response_model=PolicyList)
def get_policies(lang: LangQuery = "en") -> dict[str, Any]:
    """Every built-in policy: SADE's and the Akto templates. Only `ready` ones can be on and are evaluated."""
    with db.connection() as conn:
        return {"lang": lang, "items": [_item(p) for p in engine.list_policies(conn, lang)]}


@router.put("/policies/{policy_id}", response_model=PolicyItem, responses=problems.responses(404, 422))
def put_policy(policy_id: Annotated[str, Path(max_length=64)], body: PolicyPut, lang: LangQuery = "en") -> dict[str, Any]:
    """Turn a policy on or off, or change its YAML. A built-in policy keeps id, info.name, info.category,
    info.owasp and target (422 names the field); only severity and the conditions change (SADE: info.severity,
    scope, assert; Akto: info.severity, api_selection_filters, validate). The change is stored apart from the
    built-in YAML; sending `default_yaml` back restores it. Policies that cannot run (needs_data, unsupported): 422."""
    try:
        with db.connection() as conn:
            return _item(engine.update_policy(conn, policy_id, body.enabled, body.yaml, lang))
    except LookupError:
        raise ProblemException(404, f"no policy {policy_id}") from None
    except engine.PolicyInvalid as e:
        raise ProblemException(422, str(e), errors=[{"loc": ["body", "yaml"], "msg": p["msg"], "line": p["line"]}
                                                    for p in e.problems]) from None


@router.post("/policies/validate", response_model=PolicyValidateOut)
def validate_policy(body: PolicyValidateIn) -> dict[str, Any]:
    try:
        engine.parse_policy(body.yaml)
    except engine.PolicyInvalid as e:
        return {"valid": False, "errors": e.problems}
    return {"valid": True, "errors": []}


def _inventory_flow(conn):
    def read(run: results.Run):
        inventory = [r["payload"] for r in conn.execute(
            f"SELECT payload FROM result.inventory WHERE run_id = %s AND {results.LISTED_SQL} ORDER BY api_key",
            (run.run_id,))]
        return inventory, results.get_flow(conn, run.run_id)
    return read


@router.post("/policies/run", response_model=PolicyRunOut)
def run_policies() -> dict[str, Any]:
    """Evaluate the enabled ready policies on the latest run and store the findings (ops.findings)."""
    with db.connection() as conn:
        run = results.resolve_run(conn, None)
        items = engine.list_policies(conn)
        with conn.transaction():
            return engine.run_policies(conn, run, items, _inventory_flow(conn))


@router.get("/policies/checks", response_model=PolicyChecks, responses=problems.responses(404, 422))
def policy_checks(api_ref: Annotated[str, Query(max_length=2000)], lang: LangQuery = "en") -> dict[str, Any]:
    """Every policy on one API of the latest run: pass, fail, not_applicable or needs_data. Fail first, then
    severity. `passed / total` leaves out not_applicable and needs_data. This is a read-only legacy policy
    calculation on current inputs, not stored assessment history. Findings are created only by explicit POST."""
    try:
        api_key = api_refs.decode(api_ref)
    except ValueError as e:
        raise ProblemException(422, str(e), errors=[{"loc": ["query", "api_ref"], "msg": str(e)}]) from None
    with db.connection() as conn:
        run = results.resolve_run(conn, None)
        items = engine.list_policies(conn, lang)
        if run is None:
            raise ProblemException(404, "no analysis run has completed yet")
        inventory, _flow = _inventory_flow(conn)(run)
        stored = {r["id"] for r in conn.execute("SELECT id FROM ops.findings WHERE target_kind = 'api' AND target_ref = %s",
                                                 (api_ref,))}
    out = engine.check_api(items, inventory, api_key, stored, lang)
    if out is None:
        raise ProblemException(404, "no such API in the latest run")
    return {"lang": lang, **out}


# ---- Findings


def _csv(value: str | None, allowed: tuple[str, ...] | None, name: str) -> tuple[str, ...]:
    values = tuple(dict.fromkeys(v.strip() for v in (value or "").split(",") if v.strip()))
    bad = [v for v in values if allowed is not None and v not in allowed]
    if bad:
        msg = f"{name}: one of " + ", ".join(allowed)
        raise ProblemException(422, msg, errors=[{"loc": ["query", name], "msg": msg}])
    return tuple(sorted(values))


CsvQuery = Annotated[str | None, Query(max_length=500, description="Comma separated")]


@router.get("/findings", response_model=FindingPage, responses=problems.responses(422))
def get_findings(
    q: Annotated[str | None, Query(max_length=200, description="Searches the target, policy name and evidence")] = None,
    status: CsvQuery = None,
    category: CsvQuery = None,
    severity: CsvQuery = None,
    policy: CsvQuery = None,
    sort: FindingSort = "severity",
    order: Literal["asc", "desc"] = "desc",
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    offset: Annotated[int | None, Query(ge=0, le=1_000_000, description="Page start; not with cursor")] = None,
    cursor: Annotated[str | None, Query(max_length=4000)] = None,
    lang: LangQuery = "en",
) -> dict[str, Any]:
    """Stored legacy findings of enabled policies, without evaluating or refreshing them. Default order:
    severity (most severe first), then newest first_seen. `total` and `counts` follow every filter."""
    query = engine.FindingQuery(q=q or None, status=_csv(status, engine.FINDING_STATUSES, "status"),
                                category=_csv(category, None, "category"), severity=_csv(severity, SEVERITIES, "severity"),
                                policy=_csv(policy, None, "policy"), sort=sort, order=order)
    if cursor is not None and offset is not None:
        msg = "use cursor or offset, not both"
        raise ProblemException(422, msg, errors=[{"loc": ["query", "offset"], "msg": msg}])
    offset = offset or 0
    if cursor is not None:
        try:
            token = cursors.decode(cursor)
            cursors.check(token, run_id="findings", filters=query.as_dict(), sort=f"{sort}:{order}")
            offset = token.last[0] if len(token.last) == 1 and isinstance(token.last[0], int) else -1
            if offset < 0:
                raise cursors.InvalidCursor("cursor cannot be read")
        except cursors.InvalidCursor as e:
            raise ProblemException(422, str(e), errors=[{"loc": ["query", "cursor"], "msg": str(e)}]) from None
    with db.connection() as conn:
        items = engine.list_policies(conn, lang)
        rows, total, counts = engine.list_findings(conn, query, [p.id for p in engine.runnable(items)], limit, offset, lang)
    more = offset + limit < total
    next_cursor = (cursors.encode(cursors.Cursor("findings", query.as_dict(), f"{sort}:{order}", [offset + limit]))
                   if more else None)
    return {"lang": lang, "items": rows, "next_cursor": next_cursor, "total": total, "counts": counts}


@router.patch("/findings/{finding_id}", response_model=Finding, responses=problems.responses(404, 422))
def patch_finding(finding_id: Annotated[str, Path(max_length=64)], body: FindingPatch, lang: LangQuery = "en") -> dict[str, Any]:
    """Change the review status. status_changed_at moves only when the status changes."""
    with db.connection() as conn:
        found = engine.set_status(conn, finding_id, body.status, lang)
    if found is None:
        raise ProblemException(404, f"no finding {finding_id}")
    return found


# ---- Overview


@router.get("/overview/policy-summary", response_model=PolicySummary, responses=problems.responses(422))
def policy_summary(
    from_: Annotated[datetime | None, Query(alias="from")] = None,
    to: datetime | None = None,
    severity: CsvQuery = None,
    lang: LangQuery = "en",
) -> dict[str, Any]:
    """Compliance score, KPI cards, open findings per category, detected vs closed per day, and the data types of
    the latest run's APIs. Read-only legacy summary, not organizational compliance or asset history.
    Default range: the last 30 days. Days are UTC dates."""
    severities = list(_csv(severity, SEVERITIES, "severity")) or list(SEVERITIES)

    def bounds(now: datetime) -> tuple[datetime, datetime]:
        end = _utc(to) if to else now
        start = _utc(from_) if from_ else end - timedelta(days=30)
        if start >= end:
            raise ProblemException(422, "from must be before to", errors=[{"loc": ["query", "from"], "msg": "from must be before to"}])
        if (end - start).days > engine.MAX_DAYS:
            msg = f"at most {engine.MAX_DAYS} days"
            raise ProblemException(422, msg, errors=[{"loc": ["query", "from"], "msg": msg}])
        return start, end

    bounds(datetime.now(timezone.utc))  # 422 before touching the database
    with db.connection() as conn:
        run = results.resolve_run(conn, None)
        items = engine.list_policies(conn, lang)
        start, end = bounds(datetime.now(timezone.utc))
        inventory = _inventory_flow(conn)(run)[0] if run else []
        findings = engine.summary_findings(conn, [p.id for p in engine.runnable(items)], severities)
    return {"lang": lang, **engine.summary(findings, inventory, start, end, items, lang)}


# ---- Overview: calls timeline


def _ch_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


TIMELINE = ("SELECT intDiv(toUnixTimestamp(`@timestamp`), {s:UInt32}) * {s:UInt32} AS t, count() AS calls,"
            " countIf(`http.response.status_code` >= 500) AS errors FROM logs FINAL"
            " WHERE `@timestamp` >= {f:DateTime64(3)} AND `@timestamp` < {t:DateTime64(3)} GROUP BY t ORDER BY t")
RANGE = ("SELECT count() AS n, toUnixTimestamp64Milli(min(`@timestamp`)) AS lo,"
         " toUnixTimestamp64Milli(max(`@timestamp`)) AS hi FROM logs FINAL")


@router.get("/calls/timeline", response_model=Timeline, responses=problems.responses(422, 503))
def calls_timeline(
    from_: Annotated[datetime | None, Query(alias="from")] = None,
    to: datetime | None = None,
    bucket: Literal["auto", "minute", "hour", "day"] = "auto",
) -> dict[str, Any]:
    """Calls and 5xx responses per time bucket, from every stored log line. No logs: empty `buckets`.

    Without from/to the range is the stored logs' first to last line. Buckets are aligned to UTC (epoch
    multiples of bucket_seconds); empty buckets inside the range are filled with zeros.
    """
    try:
        if from_ is None or to is None:
            span = clickhouse.query(RANGE)[0]
            if int(span["n"]) == 0:
                return {"bucket_seconds": engine.bucket_seconds(bucket, 0), "from": from_, "to": to, "buckets": []}
            lo = datetime.fromtimestamp(int(span["lo"]) / 1000, timezone.utc)
            hi = datetime.fromtimestamp(int(span["hi"]) / 1000, timezone.utc) + timedelta(milliseconds=1)
            from_, to = from_ or lo, to or hi
        start, end = _utc(from_), _utc(to)
        if start >= end:
            raise ProblemException(422, "from must be before to", errors=[{"loc": ["query", "from"], "msg": "from must be before to"}])
        seconds = engine.bucket_seconds(bucket, (end - start).total_seconds())
        first = math.floor(start.timestamp() / seconds) * seconds
        count = math.ceil((end.timestamp() - first) / seconds)
        if count > engine.MAX_BUCKETS:
            msg = f"{count} buckets; use a larger bucket or a shorter range (at most {engine.MAX_BUCKETS})"
            raise ProblemException(422, msg, errors=[{"loc": ["query", "bucket"], "msg": msg}])
        rows = clickhouse.query(TIMELINE, {"s": seconds, "f": _ch_time(start), "t": _ch_time(end)})
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
        raise ProblemException(503, "ClickHouse is not reachable") from e
    buckets: list[dict[str, Any]] = []
    if rows:
        by_t = {int(r["t"]): r for r in rows}
        for i in range(count):
            t = first + i * seconds
            r = by_t.get(t)
            buckets.append({"t": datetime.fromtimestamp(t, timezone.utc),
                            "calls": int(r["calls"]) if r else 0, "errors": int(r["errors"]) if r else 0})
    return {"bucket_seconds": seconds, "from": start, "to": end, "buckets": buckets}


# ---- Overview: cards


@router.get("/overview/top-apis", response_model=TopApis, responses=problems.responses(422))
def overview_top_apis(
    by: Literal["calls", "errors"] = "calls",
    from_: Annotated[datetime | None, Query(alias="from")] = None,
    to: datetime | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 5,
) -> dict[str, Any]:
    """Most called (by=calls) or most failing (by=errors, 5xx; APIs without one are left out) APIs of the latest run.

    The counts are the ones log analysis matched to each API (sade.usage) over its whole analysis window, given in
    counts_from / counts_to. They are not cut to from / to: matching rows to APIs again by date would repeat the
    log analysis. from / to are echoed (default: the last 30 days)."""
    end = _utc(to) if to else datetime.now(timezone.utc)
    start = _utc(from_) if from_ else end - timedelta(days=30)
    if start >= end:
        raise ProblemException(422, "from must be before to", errors=[{"loc": ["query", "from"], "msg": "from must be before to"}])
    with db.connection() as conn:
        run = results.resolve_run(conn, None)
        items = engine.list_policies(conn)
        inventory = _inventory_flow(conn)(run)[0] if run else []
        enabled = [p.id for p in engine.runnable(items)]
        open_by_ref = {r["target_ref"]: r["n"] for r in conn.execute(
            "SELECT target_ref, count(*) AS n FROM ops.findings WHERE target_kind = 'api' AND status <> 'resolved'"
            " AND policy_id = ANY(%s) GROUP BY target_ref", (enabled,))}
    first, last = engine.usage_window(inventory)
    return {"by": by, "from": start, "to": end, "counts_from": first, "counts_to": last,
            "items": engine.top_apis(inventory, open_by_ref, by, limit)}


TRAFFIC = ("SELECT ip, countIf(rid = '') + uniqExactIf(rid, rid != '') AS calls FROM ("
           " SELECT if(`network.forwarded_ip` != '', `network.forwarded_ip`, `client.ip`) AS ip,"
           " `http.request.id` AS rid FROM logs FINAL"
           " WHERE `@timestamp` >= {f:DateTime64(3)} AND `@timestamp` < {t:DateTime64(3)})"
           " WHERE isIPv4String(ip) OR isIPv6String(ip) GROUP BY ip ORDER BY calls DESC, ip LIMIT {cap:UInt32}")
TRAFFIC_IP_CAP = 100_000


@router.get("/overview/traffic-by-scope", response_model=TrafficByScope, responses=problems.responses(422, 503))
def overview_traffic_by_scope(
    from_: Annotated[datetime | None, Query(alias="from")] = None,
    to: datetime | None = None,
) -> dict[str, Any]:
    """Calls per access scope and the 5 busiest client IPs, from sade.logs in the range (default: the last 30 days).

    Client IP: the forwarded address when there is one, else client.ip (as log analysis). A request logged by both
    a gateway and a service counts once per request id (the same rule as the log analysis call counts). Each IP is
    judged by the same function as POST /settings/scope/test with the current settings. Rows without a valid IP
    are not counted. Up to 100,000 distinct IPs are judged; `truncated` says when there were more."""
    end = _utc(to) if to else datetime.now(timezone.utc)
    start = _utc(from_) if from_ else end - timedelta(days=30)
    if start >= end:
        raise ProblemException(422, "from must be before to", errors=[{"loc": ["query", "from"], "msg": "from must be before to"}])
    try:
        rows = clickhouse.query(TRAFFIC, {"f": _ch_time(start), "t": _ch_time(end), "cap": TRAFFIC_IP_CAP + 1})
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
        raise ProblemException(503, "ClickHouse is not reachable") from e
    with db.connection() as conn:
        current = settings_service.current(conn)
    pairs = [(r["ip"], int(r["calls"])) for r in rows]
    out = engine.traffic_by_scope(pairs[:TRAFFIC_IP_CAP], current)
    return {"from": start, "to": end, **out, "truncated": len(pairs) > TRAFFIC_IP_CAP}
