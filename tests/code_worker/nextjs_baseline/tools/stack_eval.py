"""Upload each repository zip to the local stack (one at a time, the previous upload of this script removed first)
and read priority, table-reach and data-flows for its service.

usage: python stack_eval.py <zips dir> <out dir> <repo name>...
"""
import json
import ssl
import sys
import time
import urllib.parse
import urllib.error
import urllib.request
import uuid
from collections import Counter
from pathlib import Path

BASE = "https://127.0.0.1:8765/api/v1"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def call(method, path, data=None, headers=None):
    for attempt in range(90):
        req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, context=CTX, timeout=120) as r:
                body = r.read()
                return json.loads(body) if body else None
        except urllib.error.HTTPError as exc:
            if exc.code != 409 or attempt == 89:   # 409: the run is being recomputed; wait for it
                raise
            time.sleep(10)


def upload(name, zpath):
    boundary = uuid.uuid4().hex
    parts = [f'--{boundary}\r\nContent-Disposition: form-data; name="name"\r\n\r\n{name}\r\n'.encode(),
             f'--{boundary}\r\nContent-Disposition: form-data; name="files"; filename="{zpath.name}"\r\n'
             f'Content-Type: application/zip\r\n\r\n'.encode() + zpath.read_bytes() + b"\r\n",
             f"--{boundary}--\r\n".encode()]
    return call("POST", "/sources/code/uploads", b"".join(parts), {"Content-Type": f"multipart/form-data; boundary={boundary}"})


def main():
    zips, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(exist_ok=True)
    previous = None
    for repo in sys.argv[3:]:
        name = "nx-" + repo.split("__")[-1][:20].lower().replace(".", "-")
        if previous:
            try:
                call("DELETE", "/sources/code/uploads/" + urllib.parse.quote(previous))
            except Exception as exc:
                print("delete failed", previous, exc)
        started = upload(name, zips / f"{repo}.zip")
        previous = name
        run = None
        for _ in range(120):
            items = call("GET", "/sources/code/inventories")["items"]
            mine = [i for i in items if i["repo"]["name"] == "upload/" + name]
            if mine and mine[0]["mapped_run_id"] and mine[0]["scan_id"] == started["scan_id"]:
                run, services, status = mine[0]["mapped_run_id"], mine[0]["services"], mine[0]["status"]
                break
            time.sleep(10)
        if run is None:
            print(repo, "no run")
            continue
        apis, offset = [], 0
        while True:
            page = call("GET", f"/apis?run_id={run}&limit=100&offset={offset}")
            apis += [a for a in page["items"] if a["service"] in services]
            offset += 100
            if offset >= page["total"]:
                break
        grades = Counter(a["priority"]["grade"] for a in apis)
        rules = Counter(r for a in apis for r in a["priority"].get("matched_rules") or [])
        anon = Counter(str(a["priority"]["context"].get("anonymous_allowed")) for a in apis)
        flow = call("GET", f"/flow?run_id={run}")
        db_nodes = [n for n in flow.get("nodes", []) if str(n.get("id", "")).startswith("db:") and any(e.get("source") in ["svc:" + s for s in services] and e.get("target") == n["id"] for e in flow.get("edges", []))]
        reach = []
        for node in db_nodes:
            r = call("GET", f"/flow/table-reach?run_id={run}&node={urllib.parse.quote(node['id'])}")
            for t in r["tables"]:
                apis_here = [x for x in t["apis"] if x["service"] in services]
                if apis_here:
                    reach.append({"node": node["id"], "table": t["name"], "operations": t["operations"],
                                  "labels": t["labels"], "apis": len(apis_here)})
        flows = call("GET", f"/flow/data-flows?run_id={run}")
        rows = [(ty.get("label"), row["kind"], row.get("method"), row.get("path"), row.get("field"),
                 (row.get("target") or {}).get("name") if isinstance(row.get("target"), dict) else row.get("target"))
                for ty in flows.get("types", []) for row in ty.get("rows", []) if row.get("service") in services]
        kinds = Counter(r[1] for r in rows)
        result = {"repo": repo, "run": run, "services": services, "status": status, "apis": len(apis),
                  "grades": dict(grades), "rules": dict(rules.most_common(15)), "anonymous_allowed": dict(anon),
                  "table_reach": reach, "data_flow_kinds": dict(kinds),
                  "store_rows": [r for r in rows if r[1] == "store"][:40],
                  "external_rows": [r for r in rows if r[1] == "external"][:20],
                  "respond_rows": [r for r in rows if r[1] == "respond"][:40],
                  "log_rows": [r for r in rows if r[1] == "log"][:20]}
        (out / f"{repo}.json").write_text(json.dumps(result, ensure_ascii=False, indent=1, default=str), "utf-8")
        print(repo, len(apis), dict(grades), dict(kinds), flush=True)
    if previous:
        print("last upload kept:", previous)


if __name__ == "__main__":
    main()
