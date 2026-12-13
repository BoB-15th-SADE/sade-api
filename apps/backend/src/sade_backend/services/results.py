"""Reads from the result tables (postgres_tables.md 3장). Every value goes to SQL as a parameter."""

from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

import psycopg
from psycopg.rows import tuple_row
from pydantic import ValidationError
from sade_common.tables.code_sensitive import JUDGMENT_FINGERPRINT_SQL, digest

from sade_backend.cursor import InvalidCursor
from sade_backend.models import API_STATUSES, SOURCE_NAMES, PRIORITY_GRADES, PRIORITY_STATUSES, PRIORITY_V4, PRIORITY_V5, read_priority
from sade_backend.problems import ProblemException


@dataclass(frozen=True)
class Run:
    run_id: str
    finished_at: datetime
    inputs: dict[str, Any]
    settings_version: str | None = None
    priority_rule_version: str | None = None
    log_window: dict[str, Any] | None = None
    rule_version: str | None = None


class RunNotFound(LookupError):
    pass


def resolve_run(conn: psycopg.Connection, run_id: str | None) -> Run | None:
    """The completed run to read: the one asked for, or the latest. None when no run has completed yet."""
    if run_id is None:
        row = conn.execute(
            "SELECT run_id, finished_at, inputs, settings_version, priority_rule_version, log_window, rule_version FROM result.run WHERE is_latest AND status = 'done'"
        ).fetchone()
        return Run(**row) if row else None
    row = conn.execute(
        "SELECT run_id, finished_at, inputs, settings_version, priority_rule_version, log_window, rule_version FROM result.run WHERE run_id = %s AND status = 'done'",
        (run_id,),
    ).fetchone()
    if row is None:
        raise RunNotFound(run_id)
    return Run(**row)


# GET /apis


@dataclass(frozen=True)
class ApiFilters:
    """Normalized filters: lists are de-duplicated and sorted so `GET,POST` and `POST,GET` match one cursor."""

    service: tuple[str, ...] = ()
    scan_id: str | None = None
    added_since_run_id: str | None = None
    added_since_scan_id: str | None = None
    method: tuple[str, ...] = ()
    status: tuple[str, ...] = ()
    source: tuple[str, ...] = ()
    sensitive: bool | None = None
    analysis_status: str | None = None
    q: str | None = None
    external: tuple[str, ...] = ()
    exposure: tuple[str, ...] = ()
    access_scope: tuple[str, ...] = ()
    reachable: bool | None = None  # rows with reachable null match neither true nor false
    gateway_bypass: bool | None = None  # only true is a filter (api.md 3장)
    state: tuple[str, ...] = ()  # shadow, zombie, none: STATE_SQL (models.api_state)
    auth: tuple[str, ...] = ()  # access.auth_summary (v1.6)
    usage: tuple[str, ...] = ()  # sade.usage.reason: ok, not_called, no_logs_for_service
    label: tuple[str, ...] = ()  # any of these sensitive labels
    priority_grade: tuple[str, ...] = ()
    priority_status: tuple[str, ...] = ()
    # Row kinds to show (ROW_KINDS). Empty: APIs only; requests that never reached an app are left out.
    kind: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        # Omit empty added filters so cursors from before those filters existed can continue.
        return {k: list(v) if isinstance(v, tuple) else v for k, v in asdict(self).items()
                if k not in ("access_scope", "priority_grade", "priority_status", "kind", "state") or v}


# What an inventory row is (mapping_rules.md 4장). `api` rows are the inventory. The other two are kept in
# result.inventory for Flow and API details, but the list and every count leave them out unless asked:
# - gateway_probe: a request the gateway answered itself for a path no code or spec declares (a scanner probe);
# - external_target: a call our services made to a host outside them (Flow's External edge reads these).
ROW_KINDS = ("api", "gateway_probe", "external_target", "observation")
HIDDEN_KINDS = ROW_KINDS[1:]
_FLAG_SQL = {kind: f"COALESCE((payload ->> 'sade.{kind}')::boolean, false)" for kind in ("gateway_probe", "external_target")}
_FLAG_SQL["observation"] = "(payload ->> 'sade.observation_reason') IS NOT NULL"
# One kind per row; a row that is both is an external target.
ROW_KIND_SQL = (f"COALESCE(payload ->> 'sade.row_kind', CASE WHEN {_FLAG_SQL['external_target']} THEN 'external_target'"
                f" WHEN {_FLAG_SQL['observation']} THEN 'observation'"
                f" WHEN {_FLAG_SQL['gateway_probe']} THEN 'gateway_probe' ELSE 'api' END)")
LISTED_SQL = f"({ROW_KIND_SQL} = 'api')"


_LABELS_SQL = "COALESCE(payload -> 'sade.sensitive_labels', '[]'::jsonb)"
# One stored-source interpretation for positive filters, unknown filters and summary counts.
# Keep these casts identical to the existing inventory_source_* partial-index predicates.
_SOURCE_BOOL_SQL = {source: f"(payload -> 'sade.sources' ->> '{source}')::boolean" for source in SOURCE_NAMES}
_SOURCE_UNKNOWN_SQL = "NOT (" + " OR ".join(f"COALESCE({expr},false)" for expr in _SOURCE_BOOL_SQL.values()) + ")"
_ACCESS_SCOPE_SQL = """CASE WHEN payload->>'sade.access_scope' IN ('public','partner','internal')
    THEN payload->>'sade.access_scope' ELSE 'unknown' END"""


def like_pattern(q: str) -> str:
    """Substring pattern for ILIKE ... ESCAPE '\\' that matches q literally."""
    escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


@dataclass(frozen=True)
class SortKey:
    """One ORDER BY term. `expr` is never null, so keyset comparisons with `=` work."""

    expr: str
    kind: type  # str, int, bool or datetime: what a cursor may hold for this key
    desc: bool = False
    fixed: bool = False  # kept as is by `-`: missing values stay last in both directions


# models.api_state `value` in SQL, for the list filter, the sort and the counts.
STATE_SQL = (
    "CASE WHEN payload ->> 'sade.state_value' IN ('shadow', 'zombie') THEN payload ->> 'sade.state_value'"
    " ELSE 'none' END"
)
STATES = ("shadow", "zombie", "none")


def _rank(column: str, order: tuple[str, ...]) -> SortKey:
    whens = " ".join(f"WHEN '{value}' THEN {i}" for i, value in enumerate(order))
    return SortKey(f"CASE {column} {whens} ELSE {len(order)} END", int)


def _missing_last(test: str) -> SortKey:
    return SortKey(test, bool, fixed=True)


# api.md 3장 /apis, v1.6 sort orders. Category columns put the values to look at first. Every sort ends with
# api_key (unique within a run), ascending in both directions.
_SORTS: dict[str, tuple[SortKey, ...]] = {
    "priority": (_missing_last("priority_grade IS NULL"), SortKey("COALESCE(priority_grade, '')", str)),
    "path": (SortKey("path_template", str),),
    # 11-11 (issue #148): the Inventory default. Within a service, by path.
    "service": (SortKey("service", str), SortKey("path_template", str)),
    "base_url": (_missing_last("base_url IS NULL"), SortKey("COALESCE(base_url, '')", str)),
    "external": (_rank("external", ("public", "unknown", "none")),),
    "access_scope": (
        _missing_last(f"(({_ACCESS_SCOPE_SQL}) = 'unknown')"),
        _rank(f"({_ACCESS_SCOPE_SQL})", ("public", "partner", "internal")),
    ),
    "sensitive": (
        _missing_last("COALESCE(payload ->> 'sade.sensitive_state' = 'not_analyzed', false)"),
        SortKey("sensitive_count", int, desc=True),
    ),
    "auth": (_rank("auth_summary", ("none", "mismatch", "unknown", "required")),),
    "status": (_rank(f"({STATE_SQL})", STATES),),
    "calls": (SortKey("calls", int),),
    "last_seen": (_missing_last("last_seen IS NULL"), SortKey("COALESCE(last_seen, 'epoch'::timestamptz)", datetime)),
}
_API_KEY = SortKey("api_key", str)


_ASSESSMENT = "(payload -> 'sade.priority' -> 'assessment')"
_SORT_FACTS = f"({_ASSESSMENT} -> 'sort')"
# These fields are normalized by the mapper for the pinned time window. Sentinel -1
# follows known nonnegative counts in descending order, including a confirmed zero.
_V4_TIES = (
    _rank(f"({_ASSESSMENT} ->> 'impact')", ("high", "medium", "low")),
    _rank(f"({_ASSESSMENT} ->> 'reachability')", ("public", "partner")),
    _rank(f"({_SORT_FACTS} ->> 'db_write')", ("true", "false")),
    SortKey(f"COALESCE(({_SORT_FACTS} ->> 'calls')::bigint, -1)", int, desc=True),
    SortKey(f"COALESCE(({_SORT_FACTS} ->> 'dependency_count')::bigint, -1)", int, desc=True),
    _missing_last(f"({_SORT_FACTS} ->> 'last_called_at') IS NULL"),
    SortKey(f"COALESCE(({_SORT_FACTS} ->> 'last_called_at')::timestamptz, 'epoch')", datetime, desc=True),
)


def _ladder_fact(name: str, *, observed_o: bool = False) -> str:
    applicable = "priority_grade = 'P1'" if observed_o else "priority_grade IN ('P2','P3','P4','P5')"
    return f"(CASE WHEN {applicable} THEN {_SORT_FACTS} ->> '{name}' END)"


def _recent_first(expr: str) -> tuple[SortKey, SortKey]:
    return (_missing_last(f"{expr} IS NULL"),
            SortKey(f"COALESCE({expr}::timestamptz, 'epoch')", datetime, desc=True))


_V5_TIES = (
    SortKey(f"COALESCE({_ladder_fact('o_event_count', observed_o=True)}::bigint, -1)", int, desc=True),
    *_recent_first(_ladder_fact('o_last_seen_at', observed_o=True)),
    _rank(_ladder_fact('evidence_basis'), ("observation", "declaration", "inference")),
    SortKey(f"COALESCE({_ladder_fact('calls')}::bigint, -1)", int, desc=True),
    SortKey(f"COALESCE({_ladder_fact('dependency_count')}::bigint, -1)", int, desc=True),
    *_recent_first(_ladder_fact('last_called_at')),
)


def sort_keys(sort: str, priority_version: str | None = None) -> tuple[SortKey, ...]:
    """ORDER BY terms for a `sort` value; a leading `-` reverses every term except the missing-last ones."""
    name = sort.removeprefix("-")
    keys = _SORTS[name]
    if sort.startswith("-"):
        keys = tuple(k if k.fixed else SortKey(k.expr, k.kind, not k.desc) for k in keys)
    if name == "priority" and priority_version == PRIORITY_V5:
        return (*keys, *_V5_TIES, SortKey('api_key COLLATE "C"', str))
    if name == "priority" and priority_version == PRIORITY_V4:
        return (*keys, *_V4_TIES, SortKey('api_key COLLATE "C"', str))
    return (*keys, _API_KEY)


SORT_NAMES = tuple(name for base in _SORTS for name in (base, f"-{base}"))


def _cursor_value(key: SortKey, value: Any) -> Any:
    if key.kind is datetime:
        try:
            return datetime.fromisoformat(value)
        except (TypeError, ValueError) as e:
            raise InvalidCursor("cursor cannot be read") from e
    if not isinstance(value, key.kind) or (key.kind is int and isinstance(value, bool)):
        raise InvalidCursor("cursor cannot be read")
    return value


def _after(keys: tuple[SortKey, ...], last: list[Any]) -> tuple[str, list[Any]]:
    """WHERE clause for rows strictly after `last` in this order (keyset paging)."""
    if len(last) != len(keys):
        raise InvalidCursor("cursor cannot be read")
    values = [_cursor_value(k, v) for k, v in zip(keys, last, strict=True)]
    if not any(k.desc for k in keys):
        # One row comparison, so the (run_id, ..., api_key) indexes apply.
        row = ", ".join(k.expr for k in keys)
        return f"({row}) > ({', '.join(['%s'] * len(keys))})", values
    terms, params = [], []
    for i, key in enumerate(keys):
        equal = [f"{k.expr} = %s" for k in keys[:i]]
        terms.append("(" + " AND ".join([*equal, f"{key.expr} {'<' if key.desc else '>'} %s"]) + ")")
        params += [*values[:i], values[i]]
    return "(" + " OR ".join(terms) + ")", params


# ops.api_history of an inventory row (#87), null when no row was written for it.
# service_first_called_at and service_last_called_at: the first and last call of any API of the service (state.days).
HISTORY_SQL = (
    "(SELECT jsonb_build_object('first_found_at', h.first_found_at, 'last_found_at', h.last_found_at,"
    " 'first_called_at', h.first_called_at, 'last_called_at', h.last_called_at,"
    " 'service_first_called_at', s.first_called_at, 'service_last_called_at', s.last_called_at)"
    " FROM ops.api_history h, LATERAL (SELECT min(x.first_called_at) AS first_called_at,"
    " max(x.last_called_at) AS last_called_at FROM ops.api_history x WHERE x.service = h.service) s"
    " WHERE h.api_key = result.inventory.api_key)"
)
# Whether any listed API of the same service in the run is in the spec, in the code (models.api_state `missing`).
SERVICE_SOURCES_SQL = (
    "(SELECT jsonb_build_object('spec', COALESCE(bool_or((x.payload -> 'sade.sources' ->> 'spec')::boolean), false),"
    " 'code', COALESCE(bool_or((x.payload -> 'sade.sources' ->> 'code')::boolean), false))"
    " FROM result.inventory x WHERE x.run_id = result.inventory.run_id AND x.service = result.inventory.service)"
)


def with_history(payload: dict[str, Any], history: dict[str, Any] | None,
                 service_sources: dict[str, Any] | None = None) -> dict[str, Any]:
    """The payload with its ops.api_history row; models.api_history fills `last_call` and rows without history.
    `service_sources`: SERVICE_SOURCES_SQL of the row, for models.api_state."""
    return {**with_priority(payload), "history": history, "sade.service_sources": service_sources}


def with_priority(payload: dict[str, Any]) -> dict[str, Any]:
    try:
        priority = read_priority(payload.get("sade.priority"))
    except ValidationError:
        raise ProblemException(409, "Stored API priority is invalid; reanalysis is required", errors=[
            {"loc": ["priority"], "msg": "stored_priority_invalid"}]) from None
    return {**payload, "sade.priority": priority}


def _json_value(value: Any) -> Any:
    return value.isoformat() if isinstance(value, datetime) else value


def list_apis(
    conn: psycopg.Connection,
    run_id: str,
    filters: ApiFilters,
    sort: str,
    limit: int,
    after: list[Any] | None,
    offset: int = 0,
    priority_version: str | None = None,
) -> tuple[list[dict[str, Any]], list[Any] | None]:
    """One page of inventory rows, and the sort values to continue from (None on the last page).
    `offset` skips that many rows first (page numbers); `after` continues from a cursor. Not both."""
    assert not (offset and after is not None)
    where, params = _api_where(run_id, filters)
    keys = sort_keys(sort, priority_version)
    if after is not None:
        clause, values = _after(keys, after)
        where.append(clause)
        params += values

    select = ", ".join(f"{k.expr} AS k{i}" for i, k in enumerate(keys))
    order = ", ".join(f"{k.expr}{' DESC' if k.desc else ''}" for k in keys)
    sql = (
        f"SELECT {select}, api_key, payload, {HISTORY_SQL} AS history,"
        f" {SERVICE_SOURCES_SQL} AS service_sources FROM result.inventory"
        f" WHERE {' AND '.join(where)} ORDER BY {order}"
        " LIMIT %s OFFSET %s"
    )
    rows = conn.execute(sql, [*params, limit + 1, offset]).fetchall()
    if len(rows) <= limit:
        return rows, None
    rows = rows[:limit]
    return rows, [_json_value(rows[-1][f"k{i}"]) for i in range(len(keys))]


EXPORT_PAGE = 500


def all_apis(conn: psycopg.Connection, run_id: str, filters: ApiFilters, sort: str,
             priority_version: str | None = None) -> list[dict[str, Any]]:
    """Every inventory row matching the filters, in `sort` order (the CSV export, #119). Reads page by page
    with the list's own keyset, so the rows and their order are the list's."""
    out: list[dict[str, Any]] = []
    after: list[Any] | None = None
    while True:
        rows, after = list_apis(conn, run_id, filters, sort, EXPORT_PAGE, after, priority_version=priority_version)
        out += rows
        if after is None:
            return out


def count_apis(conn: psycopg.Connection, run_id: str, filters: ApiFilters) -> int:
    """How many inventory rows match the filters (the page numbers count from it)."""
    where, params = _api_where(run_id, filters)
    row = conn.execute(f"SELECT count(*) AS n FROM result.inventory WHERE {' AND '.join(where)}", params).fetchone()
    return int(row["n"])


def _api_where(run_id: str, filters: ApiFilters) -> tuple[list[str], list[Any]]:
    """The WHERE terms and their parameters for the inventory filters."""
    where = ["run_id = %s"]
    params: list[Any] = [run_id]
    columns = {"service": "service", "method": "method", "status": "status", "external": "external",
               "exposure": "exposure", "access_scope": "(" + _ACCESS_SCOPE_SQL + ")", "auth": "auth_summary",
               "priority_grade": "priority_grade", "priority_status": "priority_status"}
    for name, column in columns.items():
        values = getattr(filters, name)
        if values:
            where.append(f"{column} = ANY(%s)")
            params.append(list(values))
    if filters.scan_id:
        where.append("payload -> 'sade.code' ->> 'scan_id' = %s")
        params.append(filters.scan_id)
    if filters.added_since_run_id and filters.added_since_scan_id:
        where.append("NOT EXISTS (SELECT 1 FROM result.inventory previous "
                     "WHERE previous.run_id = %s AND previous.api_key = result.inventory.api_key "
                     "AND previous.payload -> 'sade.code' ->> 'scan_id' = %s)")
        params.extend((filters.added_since_run_id, filters.added_since_scan_id))
    if filters.source:
        # Positive source expressions match the existing partial indexes; unknown is a fixed predicate.
        assert set(filters.source) <= {*SOURCE_NAMES, "unknown"}
        terms = [_SOURCE_BOOL_SQL[s] for s in filters.source if s != "unknown"]
        if "unknown" in filters.source:
            terms.append(_SOURCE_UNKNOWN_SQL)
        where.append("(" + " OR ".join(terms) + ")")
    if filters.sensitive is not None:
        where.append("has_sensitive = %s")
        params.append(filters.sensitive)
        if not filters.sensitive:
            where.append("(" + ANALYSIS_STATUS_SQL + ") = 'completed'")
    if filters.analysis_status is not None:
        where.append("(" + ANALYSIS_STATUS_SQL + ") = %s")
        params.append(filters.analysis_status)
    if filters.usage:
        where.append("payload -> 'sade.usage' ->> 'reason' = ANY(%s)")
        params.append(list(filters.usage))
    if filters.label:
        where.append(f"jsonb_exists_any({_LABELS_SQL}, %s::text[])")
        params.append(list(filters.label))
    if filters.reachable is not None:
        where.append("reachable = %s")
        params.append(filters.reachable)
    if filters.gateway_bypass:
        where.append("gateway_bypass")
    if filters.state:
        assert set(filters.state) <= set(STATES)
        where.append(f"({STATE_SQL}) = ANY(%s)")
        params.append(list(filters.state))
    if not filters.kind or filters.kind == ("api",):
        where.append(LISTED_SQL)
    else:
        assert set(filters.kind) <= set(ROW_KINDS)
        where.append(f"({ROW_KIND_SQL}) = ANY(%s)")
        params.append(list(filters.kind))
    if filters.q:
        where.append(
            "(path_template ILIKE %s ESCAPE '\\' OR method ILIKE %s ESCAPE '\\' OR EXISTS ("
            " SELECT 1 FROM jsonb_array_elements_text(payload -> 'sade.sensitive_labels') AS l(label)"
            " WHERE l.label ILIKE %s ESCAPE '\\') OR EXISTS ("
            " SELECT 1 FROM jsonb_array_elements(COALESCE(payload -> 'sade.base_urls', '[]')) AS b(base)"
            " WHERE b.base ->> 'url' ILIKE %s ESCAPE '\\'))"
        )
        params += [like_pattern(filters.q)] * 4
    return where, params


def get_api(conn: psycopg.Connection, run_id: str, api_key: str, *, listed_only: bool = False) -> dict[str, Any] | None:
    """The API's payload with `history` (ops.api_history)."""
    row = conn.execute(
        f"SELECT payload, {HISTORY_SQL} AS history, {SERVICE_SOURCES_SQL} AS service_sources"
        " FROM result.inventory WHERE run_id = %s AND api_key = %s" + (f" AND {LISTED_SQL}" if listed_only else ""),
        (run_id, api_key),
    ).fetchone()
    return with_history(row["payload"], row["history"], row["service_sources"]) if row else None


# GET /apis/facets


def api_facets(conn: psycopg.Connection, run_id: str) -> dict[str, list[dict[str, Any]]]:
    """The values the inventory filters can take in this run, with how many APIs have each, most first.
    Hidden rows (HIDDEN_KINDS) are left out of labels, methods and usage; `kinds` counts every row by kind."""
    rows = conn.execute(
        "SELECT 'labels' AS kind, l AS value, count(*) AS count FROM result.inventory,"
        f"  jsonb_array_elements_text({_LABELS_SQL}) AS l WHERE run_id = %(run)s AND {LISTED_SQL} GROUP BY l"
        " UNION ALL"
        f" SELECT 'methods', method, count(*) FROM result.inventory WHERE run_id = %(run)s AND {LISTED_SQL} GROUP BY method"
        " UNION ALL"
        " SELECT 'usage', payload -> 'sade.usage' ->> 'reason', count(*) FROM result.inventory"
        f"  WHERE run_id = %(run)s AND {LISTED_SQL} AND payload -> 'sade.usage' ->> 'reason' IS NOT NULL GROUP BY 2"
        " UNION ALL"
        " SELECT 'observation_reasons', payload ->> 'sade.observation_reason', count(*) FROM result.inventory"
        f" WHERE run_id = %(run)s AND {ROW_KIND_SQL} = 'observation' AND payload ->> 'sade.observation_reason' IS NOT NULL GROUP BY 2"
        " UNION ALL"
        f" SELECT 'kinds', {ROW_KIND_SQL}, count(*) FROM result.inventory WHERE run_id = %(run)s GROUP BY 2",
        {"run": run_id},
    ).fetchall()
    out: dict[str, list[dict[str, Any]]] = {"labels": [], "methods": [], "usage": [], "kinds": [], "observation_reasons": []}
    for row in sorted(rows, key=lambda r: (-r["count"], r["value"])):
        out[row["kind"]].append({"value": row["value"], "count": row["count"]})
    return out


# GET /sensitive/types, /sensitive/types/{label}

_LAST_SEEN_SQL = "(payload -> 'sade.usage' ->> 'last_seen')::timestamptz"


def sensitive_types(conn: psycopg.Connection, run_id: str) -> list[dict[str, Any]]:
    """Each sensitive label of the run with how many APIs and services carry it, and the latest log call
    to one of those APIs. Most APIs first."""
    return conn.execute(
        f"SELECT l AS label, count(*) AS apis, count(DISTINCT service) AS services, max({_LAST_SEEN_SQL}) AS last_seen"
        f" FROM result.inventory, jsonb_array_elements_text({_LABELS_SQL}) AS l"
        f" WHERE run_id = %(run)s AND {LISTED_SQL} GROUP BY l ORDER BY count(*) DESC, l",
        {"run": run_id},
    ).fetchall()


def sensitive_type_apis(conn: psycopg.Connection, run_id: str, label: str) -> list[dict[str, Any]]:
    """The APIs of the run that carry one sensitive label, by service and path."""
    return conn.execute(
        f"SELECT service, api_key, method, path_template, {_LAST_SEEN_SQL} AS last_seen FROM result.inventory"
        f" WHERE run_id = %(run)s AND {LISTED_SQL} AND {_LABELS_SQL} @> jsonb_build_array(%(label)s::text)"
        " ORDER BY service, path_template, method",
        {"run": run_id, "label": label},
    ).fetchall()


# GET /services


def list_services(
    conn: psycopg.Connection, run_id: str, limit: int, after: list[Any] | None
) -> tuple[list[dict[str, Any]], list[Any] | None]:
    """One page of result.service rows by service name, with counts from the same run's inventory."""
    last: str | None = None
    if after is not None:
        if len(after) != 1 or not isinstance(after[0], str):
            raise InvalidCursor("cursor cannot be read")
        last = after[0]
    # `last` is NULL on the first page.
    rows = conn.execute(
        "SELECT s.service, s.payload, c.apis, c.sensitive_apis, c.shadow FROM result.service s"
        " CROSS JOIN LATERAL (SELECT count(*) AS apis,"
        "   count(*) FILTER (WHERE i.has_sensitive) AS sensitive_apis,"
        "   count(*) FILTER (WHERE i.payload ->> 'sade.state_value' = 'shadow') AS shadow"
        f"   FROM result.inventory i WHERE i.run_id = s.run_id AND i.service = s.service AND {LISTED_SQL}) c"
        " WHERE s.run_id = %(run)s AND (%(last)s::text IS NULL OR s.service > %(last)s)"
        " ORDER BY s.service LIMIT %(limit)s",
        {"run": run_id, "last": last, "limit": limit + 1},
    ).fetchall()
    if len(rows) <= limit:
        return rows, None
    rows = rows[:limit]
    return rows, [rows[-1]["service"]]


# GET /flow, /flow/explore


def get_flow(conn: psycopg.Connection, run_id: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT payload FROM result.flow WHERE run_id = %s", (run_id,)).fetchone()
    return row["payload"] if row else None


# GET /status


def counts(conn: psycopg.Connection, run_id: str | None) -> dict[str, Any]:
    by_status = dict.fromkeys(API_STATUSES, 0)
    by_analysis = dict.fromkeys(("pending", "running", "completed", "partial", "failed", "unknown", "not_analyzed"), 0)
    by_priority = dict.fromkeys((*PRIORITY_GRADES, "unassessed"), 0)
    by_priority_status = dict.fromkeys(PRIORITY_STATUSES, 0)
    by_state = dict.fromkeys(STATES, 0)
    if run_id is None:
        return {
            "apis": 0, "services": 0, "sensitive_apis": 0, "exposed_apis": 0, "bypass_apis": 0, "by_status": by_status,
            "by_state": by_state,
            "by_analysis": by_analysis, "by_priority": by_priority, "by_priority_status": by_priority_status,
            "hidden": dict.fromkeys(HIDDEN_KINDS, 0),
        }
    # exposed: external = public (api.md 3장 /status, v1.4)
    rows = conn.execute(
        "SELECT status, count(*) AS apis, count(*) FILTER (WHERE has_sensitive) AS sensitive,"
        " count(*) FILTER (WHERE external = 'public') AS exposed,"
        " count(*) FILTER (WHERE gateway_bypass) AS bypass"
        f" FROM result.inventory WHERE run_id = %s AND {LISTED_SQL} GROUP BY status",
        (run_id,),
    ).fetchall()
    for row in rows:
        by_status[row["status"]] = row["apis"]
    services = conn.execute("SELECT count(*) AS n FROM result.service WHERE run_id = %s", (run_id,)).fetchone()
    by_analysis.update({r["state"]: r["n"] for r in conn.execute("SELECT " + ANALYSIS_STATUS_SQL +
        f" AS state,count(*) AS n FROM result.inventory WHERE run_id=%s AND {LISTED_SQL} GROUP BY state", (run_id,))})
    for row in conn.execute("SELECT priority_grade,priority_status,count(*) AS n FROM result.inventory"
                            f" WHERE run_id=%s AND {LISTED_SQL} GROUP BY priority_grade,priority_status", (run_id,)):
        by_priority[row["priority_grade"] or "unassessed"] += row["n"]
        by_priority_status[row["priority_status"]] += row["n"]
    by_state.update({r["state"]: r["n"] for r in conn.execute(
        f"SELECT {STATE_SQL} AS state, count(*) AS n FROM result.inventory WHERE run_id=%s AND {LISTED_SQL} GROUP BY 1",
        (run_id,))})
    hidden = dict.fromkeys(HIDDEN_KINDS, 0)
    hidden.update({r["kind"]: r["n"] for r in conn.execute(
        f"SELECT {ROW_KIND_SQL} AS kind, count(*) AS n FROM result.inventory WHERE run_id=%s AND NOT ({LISTED_SQL})"
        " GROUP BY 1", (run_id,))})
    return {
        "apis": sum(by_status.values()),
        "services": services["n"],
        "sensitive_apis": sum(row["sensitive"] for row in rows),
        "exposed_apis": sum(row["exposed"] for row in rows),
        "bypass_apis": sum(row["bypass"] for row in rows),
        "by_status": by_status,
        "by_state": by_state,
        "by_analysis": by_analysis,
        "by_priority": by_priority,
        "by_priority_status": by_priority_status,
        "hidden": hidden,
    }


def metric_history(conn: psycopg.Connection, run: Run | None, current: dict[str, Any]) -> list[dict[str, Any]]:
    """At most 12 comparable completed snapshots, with the selected run's actual counts last."""
    if run is None:
        return []
    point = {"run_id": run.run_id, "finished_at": run.finished_at, "apis": current["apis"],
             "priority_p1_p2": current["by_priority"]["P1"] + current["by_priority"]["P2"],
             "external_apis": current["exposed_apis"], "sensitive_apis": current["sensitive_apis"]}
    basis = (run.inputs.get("input_scope"), run.settings_version, run.rule_version, run.priority_rule_version)
    if not all(isinstance(value, str) and value.strip() for value in basis):
        return [point]  # Unknown comparison basis cannot establish a trend across legacy runs.
    rows = conn.execute(
        "WITH candidates AS (SELECT run_id,finished_at FROM result.run WHERE status='done'"
        " AND (finished_at,run_id)<(%s,%s) AND inputs->>'input_scope'=%s AND settings_version=%s"
        " AND rule_version=%s AND priority_rule_version=%s ORDER BY finished_at DESC,run_id DESC LIMIT 11)"
        " SELECT r.run_id,r.finished_at,count(i.api_key) AS apis,"
        " count(*) FILTER (WHERE i.priority_grade IN ('P1','P2')) AS priority_p1_p2,"
        " count(*) FILTER (WHERE i.external='public') AS external_apis,"
        " count(*) FILTER (WHERE i.has_sensitive) AS sensitive_apis"
        " FROM candidates r LEFT JOIN result.inventory i ON i.run_id=r.run_id"
        f" AND {LISTED_SQL.replace('payload', 'i.payload')}"
        " GROUP BY r.run_id,r.finished_at ORDER BY r.finished_at,r.run_id",
        (run.finished_at, run.run_id, *basis),
    ).fetchall()
    return [*rows, point]


def exposure_counts(conn: psycopg.Connection, run_id: str | None) -> dict[str, int]:
    """Stored observed scopes of the whole run, using the same column as /apis?exposure=."""
    counts = dict.fromkeys(("public", "partner", "internal", "unknown"), 0)
    if run_id is not None:
        for row in conn.execute(f"SELECT exposure,count(*) AS n FROM result.inventory WHERE run_id=%s AND {LISTED_SQL} GROUP BY exposure", (run_id,)):
            counts[row["exposure"]] = row["n"]
    return counts


def access_scope_counts(conn: psycopg.Connection, run_id: str | None) -> dict[str, int]:
    """The same safely defaulted stored scope used by /apis?access_scope=."""
    counts = dict.fromkeys(("public", "partner", "internal", "unknown"), 0)
    if run_id is not None:
        for row in conn.execute(f"""SELECT {_ACCESS_SCOPE_SQL} AS scope,count(*) AS n
            FROM result.inventory WHERE run_id=%s AND {LISTED_SQL} GROUP BY 1""", (run_id,)):
            counts[row["scope"]] = row["n"]
    return counts


def source_counts(conn: psycopg.Connection, run_id: str | None) -> dict[str, int]:
    """The existing source filters' boolean interpretation; overlapping sources count independently."""
    if run_id is None:
        return dict.fromkeys((*SOURCE_NAMES, "unknown"), 0)
    return conn.execute(
        "SELECT " + ", ".join(f"count(*) FILTER (WHERE {expr}) AS {source}" for source, expr in _SOURCE_BOOL_SQL.items())
        + f", count(*) FILTER (WHERE {_SOURCE_UNKNOWN_SQL}) AS unknown FROM result.inventory"
        f" WHERE run_id=%s AND {LISTED_SQL}", (run_id,),
    ).fetchone()


# Latest finished staging row per input (postgres_tables.md 2장). The tables arrive with the worker PRs;
# until a table exists its input reads as not connected.
_INPUT_QUERIES = {
    "code": (
        "staging.code_inventory",
        "SELECT id, created_at FROM staging.code_inventory WHERE status = 'scanned'"
        " ORDER BY created_at DESC, id DESC LIMIT 1",
    ),
    "spec": (
        "staging.openapi_spec",
        "SELECT id, created_at FROM staging.openapi_spec WHERE source = 'upload'"
        " AND (conversion_status IS NULL OR conversion_status = 'converted')"
        " ORDER BY created_at DESC, id DESC LIMIT 1",
    ),
    "log": (
        "staging.log_inventory",
        "SELECT id, created_at FROM staging.log_inventory WHERE status = 'done'"
        " ORDER BY created_at DESC, id DESC LIMIT 1",
    ),
}


def latest_inputs(conn: psycopg.Connection) -> dict[str, dict[str, Any] | None]:
    """{source: {"id", "created_at"} of the newest finished staging row, or None}."""
    latest: dict[str, dict[str, Any] | None] = {}
    for source, (table, query) in _INPUT_QUERIES.items():
        exists = conn.execute("SELECT to_regclass(%s) IS NOT NULL AS ok", (table,)).fetchone()
        latest[source] = conn.execute(query).fetchone() if exists["ok"] else None
    return latest


_SERVICE_IN_TWO_SCANS = "Ambiguous service ownership: "


def analysis_activity(conn: psycopg.Connection) -> dict[str, Any] | None:
    """Work that can publish a mapping run. Expired leases are waiting to be reclaimed."""
    row = conn.execute("""SELECT status = 'running' AND COALESCE(lease_until > now(), false) AS running,
        started_at
        FROM ops.jobs
        WHERE kind IN ('mapping', 'spec_convert', 'sensitive_classify') AND status IN ('queued', 'running')
        ORDER BY running DESC, started_at, created_at, id LIMIT 1""").fetchone()
    if row is None:
        return None
    return {"state": "running", "started_at": row["started_at"]} if row["running"] else {"state": "queued"}


def analysis_failure(conn: psycopg.Connection, latest_run: Run | None) -> dict[str, Any] | None:
    """The newest mapping job when it failed after the latest run, with the reason the mapper recorded.

    Only reasons the analysis-worker names on purpose (mapping/worker.py KNOWN_FAILURES) are read; any other
    error is "unknown". None while a newer mapping is queued or running, or once a run finished after it.
    """
    row = conn.execute("""SELECT status, error, finished_at FROM ops.jobs WHERE kind = 'mapping'
        ORDER BY created_at DESC LIMIT 1""").fetchone()
    if row is None or row["status"] != "failed" or row["finished_at"] is None:
        return None
    if latest_run is not None and row["finished_at"] <= latest_run.finished_at:
        return None
    error = row["error"] or ""
    _, _, detail = error.partition(": ")
    if detail.startswith(_SERVICE_IN_TWO_SCANS):
        return {"failed_at": row["finished_at"], "reason": "service_in_two_scans",
                "service": detail[len(_SERVICE_IN_TWO_SCANS):][:200] or None}
    if detail.startswith("Ambiguous scan request order"):
        return {"failed_at": row["finished_at"], "reason": "scan_order", "service": None}
    return {"failed_at": row["finished_at"], "reason": "unknown", "service": None}


def results_stale(
    latest_run: Run | None, latest: dict[str, dict[str, Any] | None], settings_version: int | None = None
) -> bool:
    """True when the latest run is older than what it would read now (api.md 3장 /status).

    - No completed run: true when any input exists, false when there is none.
    - An input now in staging whose newest row is not the one the run read.
    - The current ops.settings version differs from the run's `settings_version`.
    The rule version joins the comparison once ops.sensitive_rule exists.
    """
    if latest_run is None:
        return any(row is not None for row in latest.values())
    if latest_run.inputs.get("selection") == "main":
        used = latest_run.inputs
        chosen = {"code": {c["id"] for c in used.get("codes", [])},
                  "spec": {u["id"] for u in used.get("uploads", [])},
                  "log": {(used.get("log") or {}).get("id")}}
        return (any(row is not None and str(row["id"]) not in chosen[source] for source, row in latest.items() if source != "code")
                or (settings_version is not None and latest_run.settings_version != str(settings_version)))
    for source, row in latest.items():
        if row is None:
            continue
        used = (latest_run.inputs or {}).get(source) or {}
        if str(used.get("id")) != str(row["id"]):
            return True
    return settings_version is not None and latest_run.settings_version != str(settings_version)


def judgments_stale(conn: psycopg.Connection, run: Run | None) -> bool:
    """A same-UUID reanalysis also invalidates a staging-backed mapping run.

    Legacy file runs have no typed classification provenance to compare.
    """
    if run is None or (not run.inputs.get("rule_version") and run.inputs.get("selection") != "main"):
        return False
    used = run.inputs
    if used.get("selection") == "main":
        from sade_common.mapping_jobs import selected_scans
        try:
            if {str(item[1]) for item in selected_scans(conn)} != {c["id"] for c in used.get("codes", [])}:
                return True
        except ValueError:
            return True
    targets = [("code_inventory", used["code"])] if used.get("code", {}).get("id") else []
    targets += [("code_inventory", item) for item in used.get("codes", [])]
    targets += [("openapi_spec", item) for item in used.get("uploads", [])]
    with conn.cursor(row_factory=tuple_row) as cur:
        for kind, target in targets:
            if used.get("selection") == "main":
                cur.execute("SELECT id,status,payload->>'rules_version' FROM ops.jobs WHERE kind='sensitive_classify' "
                    "AND payload->>'target_type'=%s AND payload->>'target_id'=%s ORDER BY created_at DESC,id DESC LIMIT 1",
                    (kind, target["id"]))
                job = cur.fetchone()
                previous = target.get("classification")
                if (job is None) != (previous is None):
                    return True
                if job and (str(job[0]) != previous["id"] or job[1] != previous["status"]
                            or (job[2] is not None and job[2] != previous["rule_version"])):
                    return True
            cur.execute("SELECT id,status," + JUDGMENT_FINGERPRINT_SQL + " FROM staging.sensitive_result "
                        "WHERE target_type=%s AND parent_id=%s AND rule_version=%s",
                        (kind, target["id"], target.get("rule_version", used.get("rule_version"))))
            row = cur.fetchone()
            current = {"id": str(row[0]), "sha256": digest(list(row[1:]))} if row else None
            if current != target.get("judgment"):
                return True
    return False


# Evaluate completeness separately from positive labels. Missing metadata is
# unknown, including historical rows; it can never establish a negative verdict.
_ANALYSIS_STATES = [
    "CASE WHEN COALESCE((payload->'sade.sources'->>'" + source + "')::boolean,false) THEN "
    "COALESCE(payload->'sade.sensitive_analysis'->'" + source + "'->>'status','unknown') END"
    for source in ("code", "spec")]
_ANALYSIS_ARRAY = "ARRAY[" + ",".join(_ANALYSIS_STATES) + "]"
ANALYSIS_STATUS_SQL = "CASE " + " ".join(
    "WHEN '" + state + "'=ANY(" + _ANALYSIS_ARRAY + ") THEN '" + state + "'"
    for state in ("failed", "running", "pending", "partial", "unknown", "not_analyzed", "completed")) + " ELSE 'unknown' END"
