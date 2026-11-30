"""Where each sensitive data type goes, from the run as stored (no model call, nothing saved).

Per data type, six kinds of place:
- collect / respond: an API whose request or response field carries the type (field detection).
- transfer: one service's API calls another's and the call carries the type (flow edge `apis` labels).
- store: code traces the field into a database write (privacy taint `database` sink). A table the API writes while
  receiving the type, with no trace, is listed as uncertain: the value may not be the one written.
- external: a call to an outside host carries the type. Labels the mapper copies from the calling API onto an
  outside call (`estimated`) are uncertain.
- log: code traces the field into a log call (privacy taint `log` sink).
"""

from collections import defaultdict
from typing import Any

from sade_backend.models import ApiDetail, DataFlowRow, DataFlows, DataFlowType
from sade_backend.services import flow as flows
from sade_backend.services.framework_checks import LABELS
from sade_backend.services.log_detection import TYPE_DEFS

KIND_ORDER = ("collect", "respond", "transfer", "store", "external", "log")
OLD_NAMES = {"card_no": "card_number", "phone_no": "phone", "account_no": "account_number", "resident_no": "rrn"}
TYPE_ORDER = list(dict.fromkeys(OLD_NAMES.get(k, k) for k in LABELS))
TYPE_INFO = {type_id: (category, sensitivity) for type_id, _, category, sensitivity, _ in TYPE_DEFS}


def _label(name: str) -> str:
    name = str(name).lower()
    return OLD_NAMES.get(name, name)


def _split(api_key: str | None) -> tuple[str | None, str | None]:
    parts = (api_key or "").split(":", 2)
    return (parts[1], parts[2]) if len(parts) == 3 else (None, None)


def analyze(graph: flows.Graph, apis: list[ApiDetail]) -> DataFlows:
    nodes = {n["id"]: n for n in graph.nodes}
    by_key = {a.api_key: a for a in apis}
    service_name = lambda node_id: (nodes.get(node_id) or {}).get("label") or node_id.removeprefix("svc:")  # noqa: E731
    rows: dict[str, list[DataFlowRow]] = defaultdict(list)

    # Edges that bring a request to an API (gateway routes, callers): lighting an API lights how it is reached.
    into: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in graph.edges:
        for call in e.get("apis") or []:
            if call.get("to_api"):
                into[call["to_api"]].append(e)

    def api_lights(api: ApiDetail) -> tuple[list[str], list[str]]:
        node_ids, edge_ids = {"svc:" + api.service}, set()
        for e in into.get(api.api_key, []):
            node_ids.update((e["source"], e["target"]))
            edge_ids.add(e["id"])
        return sorted(node_ids & nodes.keys()), sorted(edge_ids)

    def add(label: str, **row: Any) -> None:
        rows[_label(label)].append(DataFlowRow(**row))

    def api_row(api: ApiDetail, **row: Any) -> dict[str, Any]:
        node_ids, edge_ids = api_lights(api)
        code = api.code
        return {"service": api.service, "method": api.method, "path": api.path_template, "api_ref": api.api_ref,
                "file": code.file if code else None, "line": code.line if code else None,
                "node_ids": node_ids, "edge_ids": edge_ids, "field": None, "direction": None, "target": None,
                "certain": True, **row}

    def db_lights(api: ApiDetail, tables: set[str]) -> tuple[list[str], list[str]]:
        node_ids, edge_ids = api_lights(api)
        dbs = {d.database for d in (api.code.db_access if api.code else []) if d.database
               and any(t.name in tables for t in d.tables or [])}
        source = "svc:" + api.service
        extra = [e for e in graph.edges if e.get("kind") == "database" and e["source"] == source and e["target"] in dbs]
        return sorted(set(node_ids) | {e["target"] for e in extra}), sorted(set(edge_ids) | {e["id"] for e in extra})

    # Labels an API's complete taint analysis shows going nowhere outside: its inferred outside calls drop them.
    settled_outside: dict[str, set[str]] = {}
    for api in apis:
        received: set[str] = set()
        returned: set[str] = set()
        for f in api.fields:
            for lb in f.sensitive.labels:
                kind = "collect" if f.direction == "request" else "respond"
                (received if kind == "collect" else returned).add(_label(lb))
                add(lb, kind=kind, **api_row(api, field=".".join(f.field_path) or f.name, direction=f.direction))
        code = api.code
        if code is None:
            continue
        tables = lambda ops: {t.name for d in code.db_access if d.operation in ops for t in d.tables or [] if t.name}  # noqa: E731
        written, read = tables(("write", "read_write")), tables(("read", "read_write"))
        taint = code.privacy_taint
        complete = bool(taint and taint.status == "complete")
        traced_store: set[tuple[str, str]] = set()  # (table, label) the code traces a value into
        traced_any_db: set[str] = set()
        outside: set[str] = set()
        for trace in (taint.findings if taint else []):
            sink = trace.sink
            for lb in map(_label, trace.source.types):
                base = api_row(api, field=trace.source.field, file=sink.file, line=sink.line)
                if sink.kind == "database":
                    stored_in = {sink.table} if sink.table else written
                    traced_any_db.add(lb)
                    traced_store.update((t, lb) for t in stored_in)
                    node_ids, edge_ids = db_lights(api, stored_in)
                    add(lb, kind="store", **{**base, "target": ", ".join(sorted(stored_in)) or None,
                                             "node_ids": node_ids, "edge_ids": edge_ids})
                elif sink.kind == "log":
                    add(lb, kind="log", **{**base, "target": sink.call or sink.function})
                elif sink.kind == "http" and not sink.target and sink.path:
                    # A call to no known service: the value leaves the system.
                    outside.add(lb)
                    add(lb, kind="external", **{**base, "direction": "request",
                                                "target": " ".join(x for x in (sink.method, sink.path) if x)})
        if complete:
            settled_outside[api.api_key] = outside
        # Inferred stores: a table the API writes while receiving the label, unless a complete taint analysis of the
        # API sends that label to no table; and a table the API reads while returning the label.
        by_write = set() if complete else {(t, lb) for t in written for lb in received}
        by_write |= {(t, lb) for t in written for lb in received if lb in traced_any_db}
        by_read = {(t, lb) for t in read for lb in returned}
        for table, lb in sorted((by_write | by_read) - traced_store):
            node_ids, edge_ids = db_lights(api, {table})
            add(lb, kind="store", **api_row(api, certain=False, target=table, node_ids=node_ids, edge_ids=edge_ids))

    for e in graph.edges:
        if e.get("kind") not in ("http", "grpc", "message"):
            continue
        src, dst = nodes.get(e["source"]) or {}, nodes.get(e["target"]) or {}
        if src.get("type") != "service" or dst.get("type") not in ("service", "external"):
            continue
        for call in e.get("apis") or []:
            caller = by_key.get(call.get("from_api") or "")
            method, path = _split(call.get("from_api"))
            base = {"service": service_name(e["source"]), "method": method, "path": path,
                    "api_ref": caller.api_ref if caller else None, "field": None,
                    "file": caller.code.file if caller and caller.code else None,
                    "line": caller.code.line if caller and caller.code else None,
                    "node_ids": [e["source"], e["target"]], "edge_ids": [e["id"]]}
            if dst.get("type") == "external":
                settled = settled_outside.get(call.get("from_api") or "")
                for lb in call.get("request_labels") or []:
                    if call.get("estimated") and settled is not None and _label(lb) not in settled:
                        continue  # the API's complete taint analysis sends this label to no outside host
                    add(lb, kind="external", certain=not call.get("estimated"), direction="request",
                        target=dst.get("label") or e["target"], **base)
                continue
            to_method, to_path = _split(call.get("to_api"))
            target = " ".join(x for x in (service_name(e["target"]), to_method, to_path) if x)
            for direction in ("request", "response"):
                for lb in call.get(f"{direction}_labels") or []:
                    add(lb, kind="transfer", certain=True, direction=direction, target=target, **base)

    def order(row: DataFlowRow):
        return (KIND_ORDER.index(row.kind), not row.certain, row.service, row.path or "", row.method or "",
                row.field or "", row.target or "")

    types = []
    for label in sorted(rows, key=lambda x: (TYPE_ORDER.index(x) if x in TYPE_ORDER else len(TYPE_ORDER), x)):
        unique = {r.model_dump_json(): r for r in rows[label]}
        category, sensitivity = TYPE_INFO.get(label, (None, None))
        types.append(DataFlowType(label=label, category=category, sensitivity=sensitivity,
                                  rows=sorted(unique.values(), key=order)))
    return DataFlows(flow_available=bool(graph.nodes), types=types)
