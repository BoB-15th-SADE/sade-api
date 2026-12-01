"""SADE's per-API facts for any Node repository (Express, NestJS, Next.js), scanned the way an upload is scanned.

usage: python sade_facts.py <repo dir> <out json>
"""
import json
import os
import sys
import tempfile
import zipfile
from pathlib import Path

from sade_code_worker.upload_source_reader import UploadSourceReader
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.analysis.sensitive.pipeline import analyze

SKIP = {".git", "node_modules", ".next", "dist", "build", "coverage", ".turbo"}
BIN = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp4", ".mov", ".pdf", ".woff", ".woff2", ".ttf", ".ico", ".svg", ".zip", ".mp3")


def resolve(schema, defs, depth=0):
    while isinstance(schema, dict) and "$ref" in schema and depth < 10:
        schema = defs.get(schema["$ref"].rsplit("/", 1)[-1], {})
        depth += 1
    return schema if isinstance(schema, dict) else {}


def kind(schema, defs):
    s = resolve(schema, defs)
    t = s.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x != "null"), None)
    if t is None and s.get("properties"):
        t = "object"
    return t or "unknown"


def fields(schema, defs, prefix="", depth=0):
    s = resolve(schema, defs)
    out = []
    if s.get("type") == "array" or "items" in s:
        return fields(s.get("items") or {}, defs, prefix, depth)
    for name, child in (s.get("properties") or {}).items():
        out.append(prefix + name)
        if depth == 0:
            out += fields(child, defs, prefix + name + ".", depth + 1)
    return out


def main():
    repo, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2])
    with tempfile.TemporaryDirectory() as tmp:
        zpath = Path(tmp) / "src.zip"
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
            for d, ds, fs in os.walk(repo):
                ds[:] = [x for x in ds if x not in SKIP]
                for f in fs:
                    p = Path(d) / f
                    try:
                        if f.lower().endswith(BIN) or p.is_symlink() or p.stat().st_size > 5_000_000:
                            continue
                        z.write(p, repo.name + "/" + p.relative_to(repo).as_posix())
                    except OSError:
                        pass
        reader = UploadSourceReader(zpath)
        snap = reader.read(repo.name)
        reader.close()
    a = scan_snapshot(snap, "scan-1")
    inv, flow = a["code_inventory.json"], a["code_flow.json"]
    defs = inv.get("$defs") or {}
    op = {k.split("/", 1)[1][:-5]: v for k, v in a.items() if k.startswith("OpenAPI/")}
    report, _ = analyze({"inventory": inv, "flow": flow, "openapi": op}, {}, "2026-12-02T00:00:00+00:00")
    sensitive = {}
    for f in report["fields"]:
        if f.get("matches"):
            index = int(f["target"]["inventory_at"].rsplit("/", 1)[-1])
            last = f["target"]["path"][-1] if f["target"]["path"] else None
            name = last.get("property") if isinstance(last, dict) else last
            if name:
                sensitive.setdefault(index, set()).add(str(name))
    apis = []
    for index, api in enumerate(inv["apis"]):
        code = api["code"]
        req = api["fields"]["request"]
        entry = {"method": api["method"], "path": api["path"]}
        body = req["body"].get("content") or []
        body_schema = resolve(body[0]["schema"], defs) if body else {}
        required = set(body_schema.get("required") or [])
        ev = code.get("auth_evidence") or {}
        roles = [v for d in ev.get("declarations") or [] if d["name"] == "role_check" for v in d["values"]]
        role_check = any(d["name"] == "role_check" for d in ev.get("declarations") or [])
        if not ev:   # Express / Nest: the access declarations name middleware or guards, with their arguments
            roles = [arg for item in (code.get("access_declarations") or {}).get("items") or [] for arg in item.get("arguments") or []]
            role_check = bool(roles)
        apis.append({
            "method": api["method"], "path": api["path"], "framework": code.get("framework"), "file": code.get("file"),
            "request": {
                **{loc: [{"name": p["name"], "type": kind(p.get("schema"), defs)} for p in req["parameters"] if p["in"] == loc]
                   for loc in ("path", "query", "header", "cookie")},
                "body": {"media": body[0]["media_type"] if body else None,
                         "fields": [{"name": n, "type": kind(s, defs), "required": n in required}
                                    for n, s in (body_schema.get("properties") or {}).items()]} if body else None,
            },
            "responses": [{"status": r["status_code"], "fields": sorted(set(x for c in r["body"].get("content") or [] for x in fields(c.get("schema"), defs)))}
                          for r in api["fields"]["responses"] or [] if r["status_code"].startswith("2")],
            "auth": ev.get("mode") if ev else "not_decided",
            "access_declarations": [item.get("name") for item in (code.get("access_declarations") or {}).get("items") or []],
            "roles": roles, "role_check": role_check,
            "owner_check": "owner_check" in (ev.get("conditions") or []),
            "sensitive_fields": sorted(sensitive.get(index, ())),
            "db": sorted({(t["name"] or "?", e["database"]["operation"] or "?") for e in flow["edges"] if e["kind"] == "database_access"
                          and e.get("entry_api") == entry for t in e["database"]["tables"] or []}),
            "privacy": (code.get("privacy_taint") or {}).get("status"),
        })
    out.write_text(json.dumps({"repo": repo.name, "apis": apis}, ensure_ascii=False, indent=1), "utf-8")
    print(repo.name, len(apis))


if __name__ == "__main__":
    main()
