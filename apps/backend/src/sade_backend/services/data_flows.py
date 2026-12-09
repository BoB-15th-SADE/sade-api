"""Where each sensitive data type goes, from the run as stored (no model call, nothing saved).

Per data type, six kinds of place, each one a fact from code, spec or logs:
- collect / respond: an API whose request or response field carries the type (field detection). A type the API's logs
  found in no named field is a collect row with no field and no direction.
- transfer: one service's API calls another's and the call carries the type (flow edge `apis` labels).
- store: code traces the field into a database write (privacy taint `database` sink, with its table). A read only looks
  a row up and is no store. A call taken for a database call by its name (`guessed`) has no table and no evidence.
- external: code traces the field into a call to a host it resolved that is no service of ours (privacy taint `http`
  sink), or into a mail client's send (named by the client: the code worker names no host for it), or the mapper saw
  the type on an outside call by its own field definitions (not `estimated`).
- log: code traces the field into a log call (privacy taint `log` sink).
Evidence is what confirms a row; an empty list is a guess (a candidate call neither resolved in code nor seen in logs).
A store, external or log row is a `fragment` when only a part of the value reaches it (a substring, a masked copy).
Request and response rows also list what their API touches according to code: the tables it reads or writes and the
outside hosts it calls. Those are facts about the API; this module never claims the type goes there.
"""

from collections import defaultdict
from typing import Any

from sade_backend.models import ApiDetail, DataFlowRow, DataFlows, DataFlowTable, DataFlowType
from sade_backend.services import flow as flows
from sade_backend.services.framework_checks import LABELS
from sade_backend.services.log_detection import TYPE_DEFS

KIND_ORDER = ("collect", "respond", "transfer", "store", "external", "log")
OLD_NAMES = {"card_no": "card_number", "phone_no": "phone", "account_no": "account_number", "resident_no": "rrn"}
TYPE_ORDER = list(dict.fromkeys(OLD_NAMES.get(k, k) for k in LABELS))
CATEGORY = {type_id: category for type_id, _, category, _, _ in TYPE_DEFS}
# Mail clients the code worker recognises (its MAIL_CALLS); nodemailer's send is written as method SMTP.
MAIL_LIBRARIES = {"nodemailer", "@sendgrid/mail", "resend", "postmark", "mailgun.js", "@mailchimp/mailchimp_transactional"}


# Call names of SQL builders, ORMs, document and key-value stores, by the common operation they perform. A name is
# matched by its leading verb (findById -> find, deleteAll -> delete); a find-and-change call by what it changes
# (findByIdAndUpdate -> update). Raw queries (query, execute) and query-builder steps say nothing by their name, and
# keep the code's read/write; so does a name no verb matches.
OPERATION_VERBS = {
    "select": ("select", "find", "get", "scan", "count", "exists", "aggregate", "search", "fetch", "load", "populate",
               "read", "list", "ttl", "hget", "hgetall", "mget", "smembers", "zrange", "lrange"),
    "insert": ("insert", "create", "add", "put", "persist", "push", "lpush", "rpush", "sadd", "zadd", "append"),
    "update": ("update", "set", "patch", "modify", "incr", "decr", "increment", "decrement", "expire", "hset", "hincrby"),
    "upsert": ("save", "merge", "upsert", "replace", "findoneandupdate", "findandmodify"),
    "delete": ("delete", "del", "remove", "destroy", "truncate", "unset", "drop", "hdel", "srem", "zrem", "lpop", "rpop", "spop"),
}
_VERB_ORDER = sorted(((verb, op) for op, verbs in OPERATION_VERBS.items() for verb in verbs), key=lambda x: -len(x[0]))
_NO_VERB = ("query", "execute", "exec", "raw", "createquerybuilder", "addselect", "andwhere", "orwhere", "where",
            "leftjoin", "innerjoin", "orderby", "groupby")
_FIND_AND = {"update": "update", "replace": "update", "modify": "update", "delete": "delete", "remove": "delete"}
_SQL_WRITE = {"INSERT": "insert", "UPDATE": "update", "DELETE": "delete"}


def operation(call: str | None, fallback: str | None) -> str | None:
    """The common operation of one database call; `fallback` is the code's read, write or read_write."""
    name = (call or "").lower()
    code = {"read": "read", "write": "write", "read_write": "write"}.get(fallback or "")
    if not name or name.startswith(_NO_VERB) or name.endswith("builder"):
        return code
    if name.startswith("find") and "and" in name:
        tail = name.rsplit("and", 1)[1]
        for verb, op in _FIND_AND.items():
            if tail.startswith(verb):
                return op
    for verb, op in _VERB_ORDER:
        if name.startswith(verb):
            return op
    return code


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
    # Names an http sink's target may carry for one of our own services.
    services = {name for n in graph.nodes if n.get("type") == "service" for name in (n.get("label"), n["id"].removeprefix("svc:")) if name}
    services |= {a.service for a in apis}
    rows: dict[str, list[DataFlowRow]] = defaultdict(list)

    # Edges that bring a request to an API (gateway routes, callers): lighting an API lights how it is reached.
    into: dict[str, list[dict[str, Any]]] = defaultdict(list)
    # Outside hosts each API calls, by the mapper's code reading.
    outside_of: dict[str, set[str]] = defaultdict(set)
    for e in graph.edges:
        target_type = (nodes.get(e.get("target")) or {}).get("type")
        for call in e.get("apis") or []:
            if call.get("to_api"):
                into[call["to_api"]].append(e)
            if target_type == "external" and call.get("from_api"):
                outside_of[call["from_api"]].add((nodes.get(e["target"]) or {}).get("label") or e["target"])

    def api_lights(api: ApiDetail) -> tuple[list[str], list[str]]:
        node_ids, edge_ids = {"svc:" + api.service}, set()
        for e in into.get(api.api_key, []):
            node_ids.update((e["source"], e["target"]))
            edge_ids.add(e["id"])
        return sorted(node_ids & nodes.keys()), sorted(edge_ids)

    def db_lights(api: ApiDetail, tables: set[str]) -> tuple[list[str], list[str]]:
        node_ids, edge_ids = api_lights(api)
        dbs = {d.database for d in (api.code.db_access if api.code else []) if d.database
               and any(t.name in tables for t in d.tables or [])}
        source = "svc:" + api.service
        extra = [e for e in graph.edges if e.get("kind") == "database" and e["source"] == source and e["target"] in dbs]
        return sorted(set(node_ids) | {e["target"] for e in extra}), sorted(set(edge_ids) | {e["id"] for e in extra})

    def add(label: str, **row: Any) -> None:
        rows[_label(label)].append(DataFlowRow(**row))

    for api in apis:
        code = api.code
        ops: dict[str, set[str]] = defaultdict(set)
        calls: dict[str, set[str]] = defaultdict(set)
        for d in (code.db_access if code else []):
            call = (d.repository_call or d.execution).method_name if d.repository_call or d.execution else None
            op = operation(call, d.operation)
            statement_tables = [(statement, table) for statement in d.statements or []
                                for table in statement.tables or [] if table.name]
            if statement_tables:
                for statement, table in statement_tables:
                    if table.access in {"read", "read_write"}:
                        ops[table.name].add("read")
                    if table.access in {"write", "read_write"}:
                        if statement.command:
                            write_op = _SQL_WRITE.get(statement.command, "write")
                        else:
                            write_op = op if op not in {None, "read", "select"} else "write"
                        ops[table.name].add(write_op)
                    if call:
                        calls[table.name].add(call)
                for table in d.tables or []:
                    if table.name and table.name not in ops:
                        ops[table.name] = set()  # The table is known, but its operation is not.
                        if call:
                            calls[table.name].add(call)
                continue
            for t in d.tables or []:
                if t.name:
                    ops[t.name].update([op] if op else [])
                    calls[t.name].update([call] if call else [])
        order = list(OPERATION_VERBS) + ["read", "write"]
        tables = [DataFlowTable(name=name, operations=sorted(ops[name], key=order.index), calls=sorted(calls[name]))
                  for name in sorted(ops)]
        node_ids, edge_ids = api_lights(api)
        base = {"service": api.service, "method": api.method, "path": api.path_template, "api_ref": api.api_ref,
                "file": code.file if code else None, "line": code.line if code else None,
                "node_ids": node_ids, "edge_ids": edge_ids, "target": None, "part": None, "tables": [], "outside": []}
        request_types: set[tuple[str, str]] = set()
        for f in api.fields:
            evidence = [name for name in ("code", "spec", "log") if getattr(f.sensitive_from, name)]
            field = ".".join(f.field_path) or f.name
            for lb in f.sensitive.labels:
                if f.direction == "request":
                    request_types.add((_label(lb), field))
                add(lb, kind="collect" if f.direction == "request" else "respond", evidence=evidence,
                    field=field, direction=f.direction,
                    **{**base, "part": f.part, "tables": tables, "outside": sorted(outside_of.get(api.api_key, ()))})
        # A type the API's logs found only in a value (a JWT, an email address): no field and no direction is known.
        # It is listed as collected, the API taking part in it, so every type Inventory lists for the API is here.
        named = {_label(lb) for f in api.fields for lb in f.sensitive.labels}
        for lb in sorted({_label(lb) for lb in api.sensitive_labels} - named):
            add(lb, kind="collect", evidence=["log"], field=None, direction=None,
                **{**base, "tables": tables, "outside": sorted(outside_of.get(api.api_key, ()))})
        for trace in (code.privacy_taint.findings if code and code.privacy_taint else []):
            sink = trace.sink
            for lb in map(_label, trace.source.types):
                traced = {**base, "evidence": ["code"], "field": trace.source.field, "direction": None,
                          "file": sink.file, "line": sink.line, "fragment": bool(trace.fragment), "sink": sink}
                if sink.kind == "database":
                    if sink.operation == "read":
                        continue  # the value only looks a row up: nothing is stored
                    # A call taken for a database call by its name: stored somewhere, which table unknown, not confirmed.
                    table = None if sink.guessed else sink.table
                    lit_nodes, lit_edges = db_lights(api, {table} if table else set())
                    add(lb, kind="store", **{**traced, "target": table, "evidence": [] if sink.guessed else ["code"],
                                             "node_ids": lit_nodes, "edge_ids": lit_edges})
                    # A Next.js JSON field can reach a column even when its declared type was not resolved.
                    key = (lb, trace.source.field)
                    if table and sink.column and code.next_route and code.next_route.router == "app" and key not in request_types:
                        request_types.add(key)
                        add(lb, kind="collect", evidence=["code"], field=trace.source.field, direction="request",
                            **{**base, "part": "body", "file": trace.source.file, "line": trace.source.line,
                               "tables": tables, "outside": sorted(outside_of.get(api.api_key, ()))})
                elif sink.kind == "log":
                    add(lb, kind="log", **{**traced, "target": sink.call or sink.function})
                elif sink.kind == "http" and sink.target and sink.target not in services:
                    # Code resolved the host and it is no service of ours. No host: the address is unknown, maybe ours.
                    add(lb, kind="external", **{**traced, "direction": "request", "target": sink.target})
                elif sink.kind == "http" and not sink.target and (sink.method == "SMTP" or sink.library in MAIL_LIBRARIES):
                    # A mail send leaves for the mail provider: it goes outside though no host is named.
                    add(lb, kind="external", **{**traced, "direction": "request", "target": sink.library or "SMTP"})

    for e in graph.edges:
        if e.get("kind") not in ("http", "grpc", "message"):
            continue
        src, dst = nodes.get(e["source"]) or {}, nodes.get(e["target"]) or {}
        if src.get("type") != "service" or dst.get("type") not in ("service", "external"):
            continue
        evidence = [name for name, on in (("code", e.get("code") == "resolved"), ("log", e.get("observed"))) if on]
        for call in e.get("apis") or []:
            if dst.get("type") == "external" and call.get("estimated"):
                continue  # the calling API's labels copied onto the call: a guess, listed on the API row instead
            caller = by_key.get(call.get("from_api") or "")
            method, path = _split(call.get("from_api"))
            base = {"service": service_name(e["source"]), "method": method, "path": path,
                    "api_ref": caller.api_ref if caller else None, "field": None, "part": None, "tables": [], "outside": [],
                    "file": caller.code.file if caller and caller.code else None,
                    "line": caller.code.line if caller and caller.code else None,
                    # A candidate edge neither resolved in code nor seen in logs keeps no evidence: it is a guess.
                    "node_ids": [e["source"], e["target"]], "edge_ids": [e["id"]], "evidence": evidence}
            if dst.get("type") == "external":
                for lb in call.get("request_labels") or []:
                    add(lb, kind="external", direction="request", target=dst.get("label") or e["target"], **base)
                continue
            to_method, to_path = _split(call.get("to_api"))
            target = " ".join(x for x in (service_name(e["target"]), to_method, to_path) if x)
            for direction in ("request", "response"):
                for lb in call.get(f"{direction}_labels") or []:
                    add(lb, kind="transfer", direction=direction, target=target, **base)

    def order(row: DataFlowRow):
        return (KIND_ORDER.index(row.kind), row.service, row.path or "", row.method or "", row.field or "",
                row.target or "")

    def type_order(label: str):
        return (TYPE_ORDER.index(label) if label in TYPE_ORDER else len(TYPE_ORDER), label)

    types = []
    for label in sorted(rows, key=type_order):
        unique = {r.model_dump_json(): r for r in rows[label]}
        types.append(DataFlowType(label=label, category=CATEGORY.get(label), rows=sorted(unique.values(), key=order)))
    return DataFlows(flow_available=bool(graph.nodes), types=types)
