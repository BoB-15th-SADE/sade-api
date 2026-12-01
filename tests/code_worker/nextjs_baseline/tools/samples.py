"""Samples per metric with the source line they rest on, for checking against the original code. UTF-8 output."""
import json
import random
import sys
from pathlib import Path

random.seed(7)
res, repos = Path(sys.argv[1]), Path(sys.argv[2])


def line(repo, file, n):
    try:
        lines = (repos / repo / file).read_text("utf-8", "replace").splitlines()
        return lines[n - 1].strip()[:150] if 0 < n <= len(lines) else "?"
    except OSError:
        return "?"


buckets = {k: [] for k in ("db_write", "db_read", "http", "log", "response_flow", "role", "owner", "idor", "unauth_write", "resp_field")}
for f in sorted(res.glob("*.apis.json")):
    repo = f.name[:-len(".apis.json")]
    summary = json.loads((res / f"{repo}.json").read_text("utf-8"))
    for a in json.loads(f.read_text("utf-8")):
        key = f'{a["method"]} {a["path"]}'
        code = a["code"]
        for fi in (code.get("privacy_taint") or {}).get("findings") or []:
            sk, src = fi["sink"], fi["source"]
            kind = {"database": "db_" + str(sk.get("operation")), "http": "http", "log": "log", "response": "response_flow"}.get(sk["kind"])
            if kind in buckets:
                buckets[kind].append((repo, key, f'{src["field"]}@{src["file"]}:{src["line"]} `{line(repo, src["file"], src["line"])}`',
                                      f'{sk.get("table") or sk.get("target") or sk.get("call") or ""}@{sk["file"]}:{sk["line"]} `{line(repo, sk["file"], sk["line"])}`'))
        ev = code.get("auth_evidence") or {}
        for d in ev.get("declarations") or []:
            s = d["source"]
            if d["name"] == "role_check":
                buckets["role"].append((repo, key, str(d["values"]), f'{s["file"]}:{s["line"]} `{line(repo, s["file"], s["line"])}`'))
            if d["name"] == "owner_check":
                buckets["owner"].append((repo, key, "", f'{s["file"]}:{s["line"]} `{line(repo, s["file"], s["line"])}`'))
    sec = summary["security"]
    for k in sec["idor_samples"]:
        buckets["idor"].append((repo, k, "", ""))
    for k in sec["unauth_write_samples"]:
        buckets["unauth_write"].append((repo, k, "", ""))
    for s in sec["response_sensitive_samples"]:
        if any(t in ("password", "api_key", "access_token", "token", "secret", "credential") or "token" in t or "password" in t for t in s["types"]):
            buckets["resp_field"].append((repo, s["api"], s["field"], ",".join(s["types"])))
out = []
for k, items in buckets.items():
    out.append(f"## {k} ({len(items)})")
    for item in random.sample(items, min(6, len(items))):
        out.append("- " + " | ".join(item))
print("\n".join(out))
