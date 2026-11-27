"""SQL pages of an immutable run/node address index, independent of graph previews and current inputs."""

import ipaddress
from dataclasses import dataclass

import psycopg
from pydantic import ValidationError

from sade_backend import cursor as cursors
from sade_backend.models import ClientIpPage, ClientIpSnapshot, ClientOrigin
from sade_backend.services.results import RunNotFound, resolve_run


class InvalidQuery(ValueError):
    pass


class NodeNotFound(LookupError):
    pass


class SnapshotConflict(ValueError):
    pass


@dataclass(frozen=True)
class Search:
    mode: str
    q: str
    predicate: str = "TRUE"
    params: tuple = ()


def host_ip(value: str) -> str:
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
        raise ValueError("zone IDs are not host addresses in this snapshot")
    return str(address)


def normalize_query(q: str) -> Search:
    q = q.strip()
    if not q:
        return Search("all", "")
    if "%" in q:
        try:
            prefix = ipaddress.ip_address(q.split("%", 1)[0])
        except ValueError:
            prefix = None
        if isinstance(prefix, ipaddress.IPv6Address):
            raise InvalidQuery("IP zone IDs are not supported")
    try:
        address = ipaddress.ip_address(q)
    except ValueError:
        address = None
    if address is not None:
        try:
            canonical = host_ip(q)
        except ValueError as exc:
            raise InvalidQuery("IP zone IDs are not supported") from exc
        return Search("exact", canonical, "ip = %s::inet", (canonical,))
    if "/" in q:
        try:
            if "%" in q:
                raise ValueError("zone ID")
            network = ipaddress.ip_network(q, strict=False)
        except ValueError as exc:
            raise InvalidQuery("Expected a valid IPv4 or IPv6 CIDR") from exc
        return Search("cidr", str(network), "family(ip) = %s AND ip >= %s::inet AND ip <= %s::inet",
                      (network.version, str(network.network_address), str(network.broadcast_address)))
    normalized = q.lower()
    literal = normalized.replace("!", "!!").replace("%", "!%").replace("_", "!_")
    return Search("substring", normalized, "lower(host(ip)) LIKE %s ESCAPE '!'", (f"%{literal}%",))


def filters(node_id: str, search: Search, limit: int) -> dict:
    return {"endpoint": "flow_client_ips_v2", "node_id": node_id, "mode": search.mode,
            "q": search.q, "limit": limit}


def read_cursor(token: str | None, run_id: str, node_id: str, search: Search, limit: int) -> str | None:
    if token is None:
        return None
    cursor = cursors.decode(token)
    cursors.check(cursor, run_id=run_id, filters=filters(node_id, search, limit), sort="ip")
    try:
        if len(cursor.last) != 1 or not isinstance(cursor.last[0], str) or len(cursor.last[0]) > 45:
            raise ValueError("last host address")
        last = host_ip(cursor.last[0])
        if last != cursor.last[0]:
            raise ValueError("noncanonical host address")
    except ValueError as exc:
        raise cursors.InvalidCursor("cursor must contain one canonical host address") from exc
    return last


def read_page(conn: psycopg.Connection, run_id: str, node_id: str, search: Search,
              limit: int, last: str | None) -> ClientIpPage:
    # Must be the first transaction/statement on this request's pooled connection.
    with conn.transaction():
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        run = resolve_run(conn, run_id)
        if run is None:
            raise RunNotFound(run_id)
        nodes = conn.execute("""
            SELECT node->>'type' AS node_type, node->'client_origin' AS origin,
                (SELECT coalesce(sum((edge->>'count')::numeric), 0)
                 FROM jsonb_array_elements(coalesce(payload->'edges', '[]'::jsonb)) AS e(edge)
                 WHERE edge->>'source'=%s) AS root_count
            FROM result.flow CROSS JOIN LATERAL jsonb_array_elements(payload->'nodes') AS n(node)
            WHERE run_id=%s AND node->>'id'=%s LIMIT 2
        """, (node_id, run_id, node_id)).fetchall()
        if not nodes or nodes[0]["node_type"] != "clients":
            raise NodeNotFound(node_id)
        if len(nodes) != 1:
            raise SnapshotConflict("Stored origin node is not unique")
        raw_origin = nodes[0]["origin"]
        try:
            origin = ClientOrigin.model_validate(raw_origin) if raw_origin is not None else None
        except ValidationError as exc:
            raise SnapshotConflict("Stored origin metadata is invalid") from exc
        snapshot = origin.ip_snapshot if origin else None
        if snapshot is None:
            legacy = origin is None or origin.scope == "legacy"
            snapshot = ClientIpSnapshot(status="legacy" if legacy else "not_available", total=None,
                                        unattributed_count=None, reanalysis_required=True if legacy else None)
        version = origin.settings_version if origin else None
        if version is None and run.settings_version is not None:
            try:
                version = int(run.settings_version)
            except ValueError:
                raise SnapshotConflict("Stored run settings version is invalid") from None
        if origin and origin.settings_version is not None and run.settings_version is not None:
            if str(origin.settings_version) != run.settings_version:
                raise SnapshotConflict("Stored origin and run settings versions disagree")

        # Even unavailable states check this table: a missing migration is an operational error,
        # and rows behind an unavailable manifest are an inconsistent published state.
        counts = conn.execute("SELECT count(*) AS n, coalesce(sum(count), 0) AS calls "
                              "FROM result.flow_client_ip WHERE run_id=%s AND node_id=%s",
                              (run_id, node_id)).fetchone()
        total = counts["n"]
        indexed = snapshot.status in ("complete", "capped")
        if indexed:
            if (snapshot.total != total or snapshot.unattributed_count is None
                    or counts["calls"] + snapshot.unattributed_count != nodes[0]["root_count"]
                    or snapshot.reanalysis_required is not (snapshot.status == "capped")):
                raise SnapshotConflict("Stored IP snapshot manifest does not match its index")
        elif total or snapshot.total is not None:
            raise SnapshotConflict("Unavailable IP snapshot has indexed addresses or a known total")
        body = {"run_id": run_id, "node_id": node_id, "settings_version": version,
                "snapshot": snapshot, "search_total": None, "items": [], "next_cursor": None}
        if not indexed:
            return ClientIpPage.model_validate(body)

        where = f"run_id=%s AND node_id=%s AND ({search.predicate})"
        params = (run_id, node_id, *search.params)
        matched = total if search.mode == "all" else conn.execute(
            f"SELECT count(*) AS n FROM result.flow_client_ip WHERE {where}", params).fetchone()["n"]
        page_where = where + (" AND ip > %s::inet" if last is not None else "")
        page_params = (*params, *((last,) if last is not None else ()), limit + 1)
        rows = conn.execute(f"SELECT host(ip) AS ip, count FROM result.flow_client_ip WHERE {page_where} "
                            "ORDER BY result.flow_client_ip.ip ASC LIMIT %s", page_params).fetchall()
        items = [{"ip": host_ip(row["ip"]), "count": row["count"]} for row in rows[:limit]]
        body.update(search_total=matched, items=items)
        if len(rows) > limit:
            body["next_cursor"] = cursors.encode(cursors.Cursor(
                run_id, filters(node_id, search, limit), "ip", [items[-1]["ip"]]))
        return ClientIpPage.model_validate(body)
