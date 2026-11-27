"""Trace list for /flow/explore (api.md 3장): the requests that passed a service, read from ClickHouse sade.logs.

A request is one `trace.id`. Its `path` is the services its log rows name, in time order, as Flow node ids
(`svc:<name>`), so the screen can light that request's way through the graph. Client and database steps are not
in the path: a log row says which service logged it, but the client and database node names come from settings
and code that a single row does not carry. Only a service node can be a focus; any other focus gets an empty page.
"""

import logging
import urllib.error
from typing import Any

from sade_common import clickhouse, log_services
from sade_backend import cursor as cursors
from sade_backend.cursor import InvalidCursor

log = logging.getLogger("sade_backend.traces")
PAGE = 20
MAX_STEPS = 30
SORT = "time_desc"
SVC = log_services.service_expr()

# Traces whose rows name one of the focus service's log names, newest first, after the cursor.
_PAGE_SQL = f"""
SELECT `trace.id` AS trace_id, toString(min(`@timestamp`)) AS ts, anyIf(`http.request.id`, `http.request.id` != '') AS request_id
FROM logs FINAL
WHERE `trace.id` != '' AND {SVC} IN {{names:Array(String)}} {{window}}
GROUP BY trace_id
HAVING {{after}}
ORDER BY ts DESC, trace_id DESC
LIMIT {{limit:UInt32}}
"""
# The spans of those traces: which service logged each, and its parent. A span logged more than once (the same
# request stored again, a caller's and a callee's row) is one span.
_STEPS_SQL = f"""
SELECT `trace.id` AS trace_id, `span.id` AS span, any(`parent.id`) AS parent, {SVC} AS service,
       toString(min(`@timestamp`)) AS ts
FROM logs FINAL
WHERE `trace.id` IN {{ids:Array(String)}} AND {SVC} != ''
GROUP BY trace_id, span, service
ORDER BY trace_id, ts, span
"""


def aliases(conn, settings_version: str | None) -> dict[str, str]:
    """Service aliases of the settings the run used (the latest when that version is gone)."""
    row = None
    if settings_version and str(settings_version).isdigit():
        row = conn.execute("SELECT payload FROM ops.settings WHERE version = %s", (int(settings_version),)).fetchone()
    if row is None:
        row = conn.execute("SELECT payload FROM ops.settings ORDER BY version DESC LIMIT 1").fetchone()
    payload = (row or {}).get("payload") or {}
    return {a["alias"]: a["service"] for a in payload.get("service_aliases") or [] if a.get("alias") and a.get("service")}


class _Names:
    """Log service names ↔ Flow service nodes. A node is named after its group's display name; a log name reaches it
    as written, or through an alias (mapping_rules.md 2장, the rule log analysis groups names by)."""

    def __init__(self, nodes: list[dict[str, Any]], alias: dict[str, str]):
        self.ids = {n["id"] for n in nodes if n.get("type") == "service"}
        self.alias = alias

    def _group(self, name: str) -> set[str]:
        group = self.alias.get(name, name)
        return {name, group} | {a for a, s in self.alias.items() if s == group}

    def node(self, name: str) -> str | None:
        for candidate in [name, self.alias.get(name, name), *sorted(self._group(name))]:
            if "svc:" + candidate in self.ids:
                return "svc:" + candidate
        return None

    def log_names(self, node_id: str) -> list[str]:
        return sorted(self._group(node_id.removeprefix("svc:")))


def _window(log_window: dict[str, Any] | None) -> tuple[str, dict[str, str]]:
    window = log_window or {}
    start, end = window.get("from", window.get("start")), window.get("to", window.get("end"))
    clauses, params = [], {}
    if start:
        clauses.append("`@timestamp` >= parseDateTime64BestEffort({start:String}, 3)")
        params["start"] = str(start)
    if end:
        clauses.append("`@timestamp` <= parseDateTime64BestEffort({end:String}, 3)")
        params["end"] = str(end)
    return "".join(" AND " + c for c in clauses), params


def traces_through(run_id: str, focus: str, layers: tuple[str, ...], cursor: str | None, *,
                   nodes: list[dict[str, Any]] | None = None, alias: dict[str, str] | None = None,
                   log_window: dict[str, Any] | None = None) -> dict[str, Any]:
    """Requests that passed `focus`: `{items: [{trace_id, request_id, timestamp, path}], next_cursor}`."""
    after = None
    if cursor is not None:
        c = cursors.decode(cursor)
        if c.run_id != run_id or c.filters != {"focus": focus} or c.sort != SORT or len(c.last) != 2:
            raise InvalidCursor("traces_cursor belongs to another run, focus or order")
        after = [str(v) for v in c.last]
    # No layers means every layer; a request list needs the log layer.
    if not focus.startswith("svc:") or (layers and "log" not in layers):
        return {"items": [], "next_cursor": None}

    names = _Names(nodes or [], alias or {})
    window, params = _window(log_window)
    having = "1"
    if after:
        having = "(ts, trace_id) < ({last_ts:String}, {last_trace:String})"
        params |= {"last_ts": after[0], "last_trace": after[1]}
    sql = _PAGE_SQL.replace("{window}", window).replace("{after}", having)
    try:
        rows = clickhouse.query(sql, {**params, "names": _array(names.log_names(focus)), "limit": PAGE + 1})
        page, more = rows[:PAGE], len(rows) > PAGE
        steps = clickhouse.query(_STEPS_SQL, {"ids": _array([r["trace_id"] for r in page])}) if page else []
    except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
        # Flow still answers without the request list when ClickHouse cannot be read.
        log.warning("trace list unavailable for %s: %s", focus, e)
        return {"items": [], "next_cursor": None}

    by_trace: dict[str, list[dict[str, Any]]] = {}
    for row in steps:
        by_trace.setdefault(row["trace_id"], []).append(row)
    paths = {trace_id: _path(rows, names) for trace_id, rows in by_trace.items()}
    items = [{"trace_id": r["trace_id"], "request_id": r.get("request_id") or None,
              "timestamp": clickhouse.iso(r["ts"]), "path": paths.get(r["trace_id"], [])} for r in page]
    next_cursor = None
    if more and page:
        last = page[-1]
        next_cursor = cursors.encode(cursors.Cursor(run_id=run_id, filters={"focus": focus}, sort=SORT,
                                                    last=[last["ts"], last["trace_id"]]))
    return {"items": items, "next_cursor": next_cursor}


def _path(spans: list[dict[str, Any]], names: _Names) -> list[str]:
    """Walk the span tree from its root, adding a node only where the service changes (a call to another service).
    Going back up to call a second service adds the caller again, so each pair of neighbours is a real call:
    gateway → cart → product, or order → payment → order → stock. Without span ids the rows go in time order."""
    node_of = {s["span"]: names.node(s["service"]) for s in spans if s["span"]}
    children: dict[str, list[str]] = {}
    roots = []
    for s in spans:  # already in time order
        if not s["span"]:
            roots.append(s)
        elif s["parent"] and s["parent"] in node_of and s["parent"] != s["span"]:
            children.setdefault(s["parent"], []).append(s["span"])
        else:
            roots.append(s)
    path: list[str] = []

    def add(node: str | None) -> None:
        if node and (not path or path[-1] != node) and len(path) < MAX_STEPS:
            path.append(node)

    def walk(span: str, seen: set[str]) -> None:
        if span in seen:
            return
        seen.add(span)
        for child in dict.fromkeys(children.get(span, [])):
            # A span of the same service (its own outgoing call, a database call) is not a step.
            if node_of.get(child) and node_of.get(child) != node_of.get(span):
                add(node_of.get(span))
                add(node_of.get(child))
            walk(child, seen)

    seen: set[str] = set()
    for root in roots:
        add(names.node(root["service"]))
        if root["span"]:
            walk(root["span"], seen)
    return path


def _array(values: list[str]) -> str:
    """A ClickHouse Array(String) query parameter: ['a','b'] with quotes and backslashes escaped."""
    quote = lambda v: "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'"  # noqa: E731
    return "[" + ",".join(quote(v) for v in values) + "]"
