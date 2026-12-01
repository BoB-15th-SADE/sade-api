"""Score SADE against the hand-made answer files. UTF-8 markdown on stdout.

usage: python accuracy.py <scratchpad dir>
  truth/routes/<repo>.json     App Router routes from truth_routes.py (independent of SADE)
  truth/labels/<repo>.json     hand-made answers: "apis" (sampled APIs), optional "routes" (pages/api, Express, Nest)
  sade_facts/<repo>.json       SADE's facts from sade_facts.py
"""
import json
import re
import sys
from collections import Counter
from pathlib import Path

root = Path(sys.argv[1])


def norm_path(p):
    return re.sub(r"\{[^}]+\}", "{}", (p or "").rstrip("/") or "/")


def load(path):
    return json.loads(path.read_text("utf-8")) if path.is_file() else None


def route_scores(repo):
    facts = load(root / "sade_facts" / f"{repo}.json")
    if facts is None:
        return None
    labels = load(root / "truth" / "labels" / f"{repo}.json") or {}
    truth = load(root / "truth" / "routes" / f"{repo}.json") or labels.get("routes")
    if not truth:
        return None
    t = {(r["method"].upper(), norm_path(r["path"])) for r in truth}
    s = {(a["method"] or "?", norm_path(a["path"])) for a in facts["apis"]}
    tp, fp, fn = t & s, sorted(s - t), sorted(t - s)
    return {"truth": len(t), "sade": len(s), "tp": len(tp), "fp": fp, "fn": fn,
            "precision": len(tp) / len(s) if s else 0, "recall": len(tp) / len(t) if t else 0}


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    return p, r


def field_set(api, with_body=True):
    out = {}
    req = api.get("request") or {}
    for loc in ("path", "query", "header", "cookie"):
        for f in req.get(loc) or []:
            out[(loc, f["name"].lower() if loc == "header" else f["name"])] = f
    body = req.get("body") or {}
    for f in (body.get("fields") or []) if with_body else []:
        out[("body", f["name"])] = f
    return out


def sample_scores(repo):
    labels = load(root / "truth" / "labels" / f"{repo}.json")
    facts = load(root / "sade_facts" / f"{repo}.json")
    if not labels or not facts or not labels.get("apis"):
        return None
    by_key = {(a["method"], norm_path(a["path"])): a for a in facts["apis"]}
    c = Counter()
    misses = []
    for truth in labels["apis"]:
        key = (truth["method"].upper(), norm_path(truth["path"]))
        sade = by_key.get(key) or by_key.get(("*", key[1]))
        c["apis"] += 1
        if sade is None:
            c["api_missing"] += 1
            misses.append(f"API 없음 {key}")
            continue
        tf, sf = field_set(truth), field_set(sade)
        # header/cookie used only for authentication are described by the auth evidence, not as parameters
        for k in set(tf) & set(sf):
            c["field_tp"] += 1
            tt, st = tf[k].get("type"), sf[k].get("type")
            if tt and tt != "unknown":
                c["type_checked"] += 1
                c["type_ok"] += tt == st or (tt in ("number", "integer") and st in ("number", "integer"))
            if "required" in tf[k] and k[0] != "path":
                c["req_checked"] += 1
                c["req_ok"] += bool(tf[k]["required"]) == bool(sf[k].get("required"))
        c["field_fp"] += len(set(sf) - set(tf))
        c["field_fn"] += len(set(tf) - set(sf))
        for k in set(tf) - set(sf):
            misses.append(f"필드 빠짐 {key} {k}")
        for k in set(sf) - set(tf):
            misses.append(f"필드 더 있음 {key} {k}")
        # responses: 2xx field names
        t_resp = {f for r in truth.get("responses") or [] if str(r.get("status", "")).startswith("2") for f in r.get("fields") or [] if f != "?"}
        if t_resp:
            s_resp = {f for r in sade.get("responses") or [] for f in r.get("fields") or []}
            c["resp_tp"] += len(t_resp & s_resp)
            c["resp_fp"] += len(s_resp - t_resp)
            c["resp_fn"] += len(t_resp - s_resp)
        # auth
        ta, sa = truth.get("auth"), sade.get("auth")
        if ta in ("required", "optional", "none"):
            c["auth_total"] += 1
            if sa in ("unknown", "not_decided", None):
                c["auth_abstain"] += 1
            else:
                c["auth_decided"] += 1
                ok = sa == ta
                c["auth_ok"] += ok
                if not ok:
                    misses.append(f"인증 {key} 정답 {ta} SADE {sa}")
        # roles: a check found (any role / admin flag), and its values when the code names them as strings
        tr = {r.lower() for r in truth.get("roles") or []}
        sr = {r.lower() for r in sade.get("roles") or []}
        if tr:
            c["role_cases"] += 1
            found = bool(sade.get("role_check")) or bool(sr)
            c["role_found"] += found
            if not found:
                misses.append(f"역할 검사 못 찾음 {key} 정답 {sorted(tr)}")
            if sr:
                c["role_valued"] += 1
                c["role_values_ok"] += tr == sr
                if tr != sr:
                    misses.append(f"역할 값 {key} 정답 {sorted(tr)} SADE {sorted(sr)}")
        elif sade.get("role_check") or sr:
            c["role_extra"] += 1
            misses.append(f"역할 검사 더 있음 {key} SADE {sorted(sr)}")
        # owner
        if "owner_check" in truth:
            c["owner_total"] += 1
            c["owner_ok"] += bool(truth["owner_check"]) == bool(sade.get("owner_check"))
            if bool(truth["owner_check"]) != bool(sade.get("owner_check")):
                misses.append(f"소유자 확인 {key} 정답 {truth['owner_check']} SADE {sade.get('owner_check')}")
        # sensitive
        ts = {x.lower() for x in truth.get("sensitive_fields") or []}
        ss = {x.lower() for x in sade.get("sensitive_fields") or []}
        c["sens_tp"] += len(ts & ss)
        c["sens_fp"] += len(ss - ts)
        c["sens_fn"] += len(ts - ss)
        for x in ts - ss:
            misses.append(f"민감 빠짐 {key} {x}")
        for x in ss - ts:
            misses.append(f"민감 더 있음 {key} {x}")
        # db
        td = {(d["collection"].lower(), d["operation"]) for d in truth.get("db") or []}
        sd = {(n.lower(), o) for n, o in sade.get("db") or []}
        c["db_tp"] += len(td & sd)
        c["db_fp"] += len(sd - td)
        c["db_fn"] += len(td - sd)
        for x in td - sd:
            misses.append(f"DB 빠짐 {key} {x}")
        for x in sd - td:
            misses.append(f"DB 더 있음 {key} {x}")
    return c, misses


def pct(x):
    return "-" if x is None else f"{100 * x:.0f}%"


repos = sorted({p.stem for p in (root / "sade_facts").glob("*.json")})
lines = ["## API 정확도 (메서드와 경로 쌍)", "",
         "| 저장소 | 정답 | SADE | TP | FP | FN | precision | recall |", "|---|---|---|---|---|---|---|---|"]
details = []
for repo in repos:
    s = route_scores(repo)
    if s is None:
        continue
    lines.append(f"| {repo} | {s['truth']} | {s['sade']} | {s['tp']} | {len(s['fp'])} | {len(s['fn'])} | {pct(s['precision'])} | {pct(s['recall'])} |")
    if s["fp"] or s["fn"]:
        details.append(f"- {repo}: FP {s['fp'][:40]} / FN {s['fn'][:40]}")
lines += ["", "FP, FN 목록:", *details, "",
          "## 표본 API 정확도 (사람이 만든 정답과 비교)", "",
          "| 저장소 | API | 요청 필드 P/R | 타입 일치 | 필수 일치 | 응답 필드 P/R | 인증 판정/일치/판정 안 함 | 역할 검사 발견 (값 일치) | 소유자 확인 일치 | 민감 필드 P/R | DB P/R |",
          "|---|---|---|---|---|---|---|---|---|---|---|"]
total = Counter()
all_misses = []
for repo in repos:
    r = sample_scores(repo)
    if r is None:
        continue
    c, misses = r
    total.update(c)
    all_misses += [f"{repo}: {m}" for m in misses]
    fp_, fr_ = prf(c["field_tp"], c["field_fp"], c["field_fn"])
    rp, rr = prf(c["resp_tp"], c["resp_fp"], c["resp_fn"])
    sp, sr = prf(c["sens_tp"], c["sens_fp"], c["sens_fn"])
    dp, dr = prf(c["db_tp"], c["db_fp"], c["db_fn"])
    lines.append(f"| {repo} | {c['apis'] - c['api_missing']}/{c['apis']} | {pct(fp_)}/{pct(fr_)} | {c['type_ok']}/{c['type_checked']} | {c['req_ok']}/{c['req_checked']} | "
                 f"{pct(rp)}/{pct(rr)} | {c['auth_decided']}/{c['auth_ok']}/{c['auth_abstain']} | {c['role_found']}/{c['role_cases']} ({c['role_values_ok']}/{c['role_valued']}) | "
                 f"{c['owner_ok']}/{c['owner_total']} | {pct(sp)}/{pct(sr)} | {pct(dp)}/{pct(dr)} |")
print("\n".join(lines))
print("\n표본에서 틀린 항목:\n" + "\n".join("- " + m for m in all_misses))
