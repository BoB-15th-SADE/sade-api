"""Scan a repository folder the way an upload is scanned and write a normalized summary of everything that can
change between code versions (APIs, fields, auth, privacy, flows). Used for before/after comparison.

usage: python snapshot_scan.py <repo dir> <out json>   (run with PYTHONPATH set to the code version to measure)
"""
import json
import os
import sys
import tempfile
import zipfile
from pathlib import Path

from sade_code_worker.upload_source_reader import UploadSourceReader
from sade_code_worker.scan import scan_snapshot

SKIP = {".git", "node_modules", ".next", "dist", "build", "coverage", ".turbo"}


def schema_keys(schema, defs, depth=0):
    if not isinstance(schema, dict) or depth > 4:
        return None
    if "$ref" in schema:
        return "$ref:" + schema["$ref"].rsplit("/", 1)[-1]
    if "properties" in schema:
        return {k: schema_keys(v, defs, depth + 1) or v.get("type") for k, v in sorted(schema["properties"].items())}
    if "items" in schema:
        return ["items", schema_keys(schema["items"], defs, depth + 1)]
    return schema.get("type") or schema.get("state")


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
                        if not p.is_symlink() and p.stat().st_size <= 5_000_000:
                            z.write(p, repo.name + "/" + p.relative_to(repo).as_posix())
                    except OSError:
                        pass
        reader = UploadSourceReader(zpath)
        snap = reader.read(repo.name)
        reader.close()
    a = scan_snapshot(snap, "scan-1")
    inv, flow = a["code_inventory.json"], a["code_flow.json"]
    defs = inv.get("$defs") or {}
    apis = {}
    for api in inv["apis"]:
        key = f'{api["service"]["name"]} {api["method"]} {api["path"]}'
        code = api["code"]
        req = api["fields"]["request"]
        apis[key] = {
            "framework": code.get("framework"), "file": code.get("file"), "line": code.get("line"),
            "params": sorted(f'{p["in"]}:{p["name"]}' for p in req["parameters"]),
            "body": [(c["media_type"], schema_keys(c.get("schema"), defs)) for c in req["body"].get("content") or []],
            "responses": sorted((r["status_code"], json.dumps([schema_keys(c.get("schema"), defs) for c in r["body"].get("content") or []], sort_keys=True))
                                for r in api["fields"]["responses"] or []),
            "access": code.get("access"), "access_declarations": code.get("access_declarations"),
            "auth_evidence": code.get("auth_evidence"),
            "privacy": [(code.get("privacy_taint") or {}).get("status"),
                        sorted(f'{f["source"]["field"]}->{f["sink"]["kind"]}:{f["sink"].get("table") or f["sink"].get("target") or ""}'
                               for f in (code.get("privacy_taint") or {}).get("findings", []))],
        }
    edges = sorted(json.dumps({k: e.get(k) for k in ("kind", "entry_api", "database", "http_call", "to", "from")}, sort_keys=True)
                   for e in flow["edges"])
    summary = {"apis": apis, "defs": {k: schema_keys(v, defs) for k, v in sorted(defs.items())}, "edges": edges,
               "nodes": sorted(f'{k}:{v.get("kind")}:{v.get("name")}' for k, v in flow["nodes"].items()),
               "issues": sorted({i["code"] for i in inv["scan"]["issues"]}), "status": inv["scan"]["status"]}
    out.write_text(json.dumps(summary, ensure_ascii=False, indent=1, sort_keys=True), "utf-8")
    print(repo.name, len(apis), "apis", len(edges), "edges")


if __name__ == "__main__":
    main()
