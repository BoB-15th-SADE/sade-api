"""Which APIs reach a database's tables, and which of them the outside can call (api.md 3장 /flow/table-reach).

A table is reached directly by the APIs whose code reads or writes it (the database edge's `tables[].by_api`), and
indirectly by the APIs that call those, up the stored call relations (impact.py, at most MAX_DEPTH calls up).
An API counts as external when the inventory says it is public, or when clients call it directly in the flow.
Links come from code mapping and observed calls, not from a query log: they are evidence, not proof of access.
"""

from typing import Any

from sade_backend.models import ApiDetail
from sade_backend.services import flow as flows, impact


def _api(api: ApiDetail, external: bool) -> dict[str, Any]:
    return {"api_ref": api.api_ref, "method": api.method, "path": api.path_template.split("?")[0],
            "service": api.service, "external": external}


def reach(graph: flows.Graph, apis: list[ApiDetail], node_id: str) -> dict[str, Any]:
    by_key = {api.api_key: api for api in apis}
    tables: dict[tuple[str | None, str], dict[str, Any]] = {}
    for edge in graph.edges:
        if edge.get("target") != node_id or edge.get("kind") != "database":
            continue
        for t in edge.get("tables") or []:
            table = tables.setdefault((t.get("schema"), t.get("name")), {
                "schema": t.get("schema"), "name": t.get("name"), "operations": set(), "labels": set(), "keys": set()})
            if t.get("operation"):
                table["operations"].add(t["operation"])
            table["labels"].update(edge.get("labels") or [])
            table["keys"].update(k for k in t.get("by_api") or [] if k)

    upstream_cache: dict[str, list[dict[str, Any]]] = {}

    def upstream(api: ApiDetail) -> list[dict[str, Any]]:
        if api.api_key not in upstream_cache:
            upstream_cache[api.api_key] = impact.impact(graph, api.api_key, api.service)["upstream"]
        return upstream_cache[api.api_key]

    def is_external(api: ApiDetail) -> bool:
        return api.external == "public" or any(s["node_kind"] == "clients" and s["depth"] == 1 for s in upstream(api))

    out = []
    for (_, _), table in sorted(tables.items(), key=lambda kv: (kv[0][0] or "", kv[0][1] or "")):
        direct = [by_key[k] for k in sorted(table["keys"]) if k in by_key]
        entries: dict[tuple[str, str], dict[str, Any]] = {}
        for api in direct:
            for step in upstream(api):
                caller = by_key.get(step.get("api_key") or "")
                if caller is None or caller.api_key in table["keys"] or not is_external(caller):
                    continue
                entries.setdefault((caller.api_ref, api.api_ref), {
                    **_api(caller, True), "via": _api(api, is_external(api)), "calls": step["depth"]})
        out.append({
            "schema": table["schema"], "name": table["name"],
            "operations": sorted(table["operations"]), "labels": sorted(table["labels"]),
            "apis": [_api(api, is_external(api)) for api in direct],
            "unidentified_apis": len(table["keys"] - set(by_key)),
            "external_entries": sorted(entries.values(), key=lambda e: (e["calls"], e["service"], e["path"], e["method"])),
        })
    return {"node": node_id, "tables": out}
