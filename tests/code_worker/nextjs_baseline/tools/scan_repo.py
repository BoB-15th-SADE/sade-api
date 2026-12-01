"""Scan one cloned repository the way an upload is scanned and print a JSON summary.

usage: python -I scan_repo.py <repo dir> <out json>
"""
import io
import json
import os
import re
import sys
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

from sade_code_worker.upload_source_reader import UploadSourceReader
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.analysis.sensitive.pipeline import analyze

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
SKIP = {".git", "node_modules", ".next", "dist", "build", "coverage", ".turbo"}
ROUTE = re.compile(r"(?:^|/)app/(?:.*/)?route\.[cm]?[jt]sx?$")
PAGES = re.compile(r"(?:^|/)pages/api/.+\.[cm]?[jt]sx?$")


def walk(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP]
        for name in filenames:
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            yield path.relative_to(root).as_posix(), path


def exported_methods(src: str) -> set[str]:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    src = re.sub(r"(?m)//.*$", "", src)
    found = set()
    for m in re.finditer(r"export\s+(?:async\s+)?function\s+(\w+)", src):
        found.add(m.group(1))
    for m in re.finditer(r"export\s+(?:const|let|var)\s+(\w+)\s*[:=]", src):
        found.add(m.group(1))
    for m in re.finditer(r"export\s+(?:const|let|var)\s*\{([^}]*)\}\s*=", src):
        found.update(x.split(":")[-1].strip() for x in m.group(1).split(","))
    for m in re.finditer(r"export\s*\{([^}]*)\}", src):
        for item in m.group(1).split(","):
            found.add(item.split(" as ")[-1].strip())
    return {x for x in found if x in METHODS}


def main():
    repo, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2])
    expected = {}
    pages = []
    for rel, path in walk(repo):
        if ROUTE.search(rel) and "/_" not in "/" + rel:
            try:
                expected[rel] = sorted(exported_methods(path.read_text("utf-8", "replace")))
            except OSError:
                pass
        elif PAGES.search(rel):
            pages.append(rel)
    with tempfile.TemporaryDirectory() as tmp:
        zpath = Path(tmp) / "src.zip"
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
            for rel, path in walk(repo):
                try:
                    if path.stat().st_size > 5_000_000:
                        continue
                    z.write(path, repo.name + "/" + rel)
                except OSError:
                    pass
        reader = UploadSourceReader(zpath)
        snap = reader.read(repo.name)
        reader.close()
    artifacts = scan_snapshot(snap, "scan-1")
    inv = artifacts["code_inventory.json"]
    flow = artifacts["code_flow.json"]
    apis = inv["apis"]
    openapi = {k.split("/", 1)[1][:-5]: v for k, v in artifacts.items() if k.startswith("OpenAPI/")}
    sensitive = {"status": None, "apis": 0, "types": {}}
    try:
        report, _ = analyze({"inventory": inv, "flow": flow, "openapi": openapi}, {}, "2026-12-01T00:00:00+00:00")
        sensitive["status"] = report["status"]
        types = Counter()
        hit_apis = set()
        for f in report["fields"]:
            kinds = [m.get("type") or m.get("type_id") or m.get("id") or json.dumps(m)[:40] for m in f.get("matches") or []]
            if kinds:
                types.update(kinds)
                hit_apis.add((f.get("target") or {}).get("inventory_at"))
        sensitive["apis"] = len(hit_apis)
        sensitive["fields"] = sum(1 for f in report["fields"] if f.get("matches"))
        sensitive["types"] = dict(types.most_common(12))
        sensitive["sample_match"] = next((f["matches"] for f in report["fields"] if f.get("matches")), None)
    except Exception as exc:  # report, do not hide
        sensitive["status"] = "error: " + type(exc).__name__ + ": " + str(exc)[:200]
    next_apis = [a for a in apis if a["code"].get("framework") == "nextjs"]

    def has_props(schema):
        return isinstance(schema, dict) and bool(schema.get("properties"))

    writes = [a for a in next_apis if a["method"] in ("POST", "PUT", "PATCH")]
    body_known = [a for a in writes if any(has_props(c.get("schema")) for c in a["fields"]["request"]["body"].get("content") or [])]
    any_req = [a for a in next_apis if any(p["in"] != "path" for p in a["fields"]["request"]["parameters"])
               or any(has_props(c.get("schema")) for c in a["fields"]["request"]["body"].get("content") or [])]
    resp_known = [a for a in next_apis if any(has_props(c.get("schema")) or (c.get("schema") or {}).get("items")
                                               for r in a["fields"]["responses"] or [] for c in (r["body"].get("content") or []))]
    auth = Counter((a["code"].get("auth_evidence") or {}).get("mode", "none") for a in next_apis)
    db = [e for e in flow["edges"] if e.get("kind") == "database_access"]
    db_entry = [e for e in db if e.get("entry_api")]
    tables = Counter(t["name"] for e in db_entry for t in ((e.get("database") or {}).get("tables") or [{"name": None}]))
    found = Counter((a["code"]["file"].split("/", 1)[1] if a["code"]["file"].startswith(repo.name + "/") else a["code"]["file"], a["method"]) for a in next_apis)
    exp_pairs = {(rel, m) for rel, ms in expected.items() for m in ms}
    got_pairs = set(found)
    missing = sorted(p for p in exp_pairs if p not in got_pairs)
    extra = sorted(p for p in got_pairs if p not in exp_pairs and not PAGES.search(p[0]))
    issues = Counter(i["code"] for i in inv["scan"]["issues"])
    # ---------- security context ----------
    from sade_common.sensitive import effective
    from sade_code_worker.scan.node.privacy import name_key
    rules = effective(None).names
    defs = inv.get("$defs") or {}
    idx = {f"/apis/{i}": a for i, a in enumerate(apis)}
    sens_fields = []
    try:
        for f in report["fields"]:
            if f.get("matches"):
                t = f.get("target") or {}
                a = idx.get(t.get("inventory_at"))
                if a is not None and a["code"].get("framework") == "nextjs":
                    sens_fields.append({"api": f'{a["method"]} {a["path"]}', "location": t.get("location"),
                                        "field": ".".join(str(p) for p in t.get("path") or []),
                                        "types": sorted({m.get("type_id") for m in f["matches"]})})
    except NameError:
        pass
    sens_api = {s["api"] for s in sens_fields}
    resp_sens = [s for s in sens_fields if str(s["location"]).startswith("response")]
    model_sens = {}
    for name, schema in defs.items():
        hits = sorted(k for k in (schema.get("properties") or {}) if rules.get(name_key(k)))
        if hits:
            model_sens[name] = hits
    reached = {}
    for e in db_entry:
        d = e.get("database") or {}
        for t in d.get("tables") or []:
            reached.setdefault(t["name"], set()).add((d.get("operation"), f'{e["entry_api"]["method"]} {e["entry_api"]["path"]}'))
    sens_collections = {n: model_sens[n] for n in reached if n in model_sens}
    sens_db = Counter(op for n in sens_collections for op, _ in reached[n])
    taint = Counter((a["code"].get("privacy_taint") or {}).get("status") for a in next_apis)
    taint_reasons = Counter(r for a in next_apis for r in (a["code"].get("privacy_taint") or {}).get("unresolved") or [])
    findings = [(f'{a["method"]} {a["path"]}', f["source"]["field"], f["sink"]["kind"], f["sink"].get("operation"),
                 f["sink"].get("table") or f["sink"].get("target") or f["sink"].get("call") or "")
                for a in next_apis for f in (a["code"].get("privacy_taint") or {}).get("findings") or []]
    sink_kinds = Counter((k, op) if k == "database" else k for _, _, k, op, _ in findings)
    mode = lambda a: (a["code"].get("auth_evidence") or {}).get("mode")
    conds = lambda a: (a["code"].get("auth_evidence") or {}).get("conditions") or []
    write_methods = ("POST", "PUT", "PATCH", "DELETE")
    db_apis = {f'{e["entry_api"]["method"]} {e["entry_api"]["path"]}' for e in db_entry}
    key = lambda a: f'{a["method"]} {a["path"]}'
    unauth_write = [key(a) for a in next_apis if a["method"] in write_methods and mode(a) != "required"]
    unauth_sens = [key(a) for a in next_apis if key(a) in sens_api and mode(a) != "required"]
    authz = [key(a) for a in next_apis if "authorization_check" in conds(a)]
    owner = [key(a) for a in next_apis if "owner_check" in conds(a)]
    idor = [key(a) for a in next_apis if "{" in a["path"] and key(a) in db_apis and mode(a) == "required"
            and "owner_check" not in conds(a) and "authorization_check" not in conds(a)]
    security = {
        "sensitive_apis": len(sens_api), "sensitive_fields": len(sens_fields),
        "response_sensitive": len(resp_sens), "response_sensitive_samples": resp_sens[:40],
        "sensitive_models": model_sens, "sensitive_collections": {k: v for k, v in sens_collections.items()},
        "sensitive_collection_ops": dict(sens_db),
        "taint": dict(taint), "taint_reasons": dict(taint_reasons.most_common(8)),
        "flow_sinks": {str(k): v for k, v in sink_kinds.items()}, "flow_samples": findings[:60],
        "unauth_write": len(unauth_write), "unauth_write_samples": unauth_write[:20],
        "unauth_sensitive": len(unauth_sens), "unauth_sensitive_samples": unauth_sens[:20],
        "authz": len(authz), "authz_samples": authz[:10], "owner": len(owner), "owner_samples": owner[:10],
        "idor_candidates": len(idor), "idor_samples": idor[:15],
    }
    summary = {
        "security": security,
        "repo": repo.name, "files_read": len(snap.files), "route_files": len(expected),
        "route_methods": len(exp_pairs), "pages_api_files": len(pages),
        "apis_total": len(apis), "apis_nextjs": len(next_apis),
        "frameworks": dict(Counter(a["code"].get("framework") for a in apis)),
        "writes": len(writes), "write_body_known": len(body_known), "req_fields_any": len(any_req),
        "resp_known": len(resp_known), "auth": dict(auth), "sensitive": sensitive,
        "db_edges": len(db), "db_edges_from_api": len(db_entry), "apis_with_db": len({json.dumps(e["entry_api"], sort_keys=True) for e in db_entry}),
        "collections": dict(tables.most_common(30)), "node_kinds": dict(Counter(n.get("kind") for n in flow["nodes"].values())), "db_samples": db_entry[:2], "null_samples": [{"call": (e.get("database") or {}).get("repository_call"), "at": e["evidence"][:1]} for e in db_entry if not (e.get("database") or {}).get("tables")][:10],
        "scan_status": inv["scan"]["status"], "issues": dict(issues),
        "missing": missing[:60], "extra": extra[:30],
        "issue_samples": [i for i in inv["scan"]["issues"] if i["code"] not in ("TYPE_UNRESOLVED", "RESPONSES_UNRESOLVED")][:25],
    }
    out.write_text(json.dumps(summary, ensure_ascii=False, indent=1), "utf-8")
    (out.with_suffix(".apis.json")).write_text(json.dumps(next_apis, ensure_ascii=False, indent=1), "utf-8")
    print(json.dumps({k: summary[k] for k in ("repo", "route_methods", "apis_nextjs", "write_body_known", "writes", "resp_known", "auth", "apis_with_db", "scan_status")}, ensure_ascii=False))


if __name__ == "__main__":
    main()
