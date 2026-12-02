"""Build a public, immutable projection from the scanner and mapper output (operator only)."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from tempfile import NamedTemporaryFile

from sade_backend.models import read_priority
from sade_backend.services.inventory_priority import needs, reason_labels

PRIMARY = "run-public-bank-v1"
COMPARE = "run-public-bank-compare-v1"
VERSION = "public-bank-1"
CASES = (
    ("transfer", "모바일 이체", "고객의 이체 요청이 이상거래 확인과 원장 반영, 알림으로 이어지는 경로입니다.",
     "transfer-service", "POST", "/v1/transfers"),
    ("partner", "제휴사 계좌 조회", "제휴 Gateway에서 고객 동의를 거쳐 계좌 조회로 이어지는 근거입니다.",
     "partner-service", "GET", "/open-banking/v1/accounts/{accountId}"),
    ("identity", "본인확인 API 점검", "식별정보를 처리하는 API의 우선순위 근거와 후속 조치를 확인합니다.",
     "identity-service", "POST", "/v1/identity/verifications"),
)
EXPECTED = {"고객·가입·본인확인":140, "계좌·거래내역":190, "이체·결제":170, "카드·가맹점":150,
            "대출":140, "이상거래·접근 관리":95, "오픈뱅킹·제휴":85, "정산·감사·운영":84}


def public_id(key):
    return sha256(key.encode()).hexdigest()[:20]


def select(record, names):
    return {key: record[key] for key in names if key in record}


def project(bundle):
    from evidence import enrich
    inv, graph = bundle["inventory"], bundle["flow"]
    if inv["sade.run_id"] != PRIMARY or graph["sade.run_id"] != PRIMARY:
        raise ValueError("Inventory and Flow must belong to the default run")
    records, comparison, ids, tuples = [], {}, {}, set()
    for api in inv["sade.apis"]:
        service = api["sade.service"]
        key = api["sade.api_key"]
        ident = public_id(key)
        identity = (service, api["http.request.method"], api["sade.path_template"])
        if key in ids or identity in tuples:
            raise ValueError(f"Duplicate API {identity}")
        ids[key] = ident
        tuples.add(identity)
        decision = read_priority(api.get("sade.priority"))
        code = api.get("sade.code") or {}
        usage = api["sade.usage"]
        row = dict(id=ident, service=service, method=identity[1], path=identity[2],
                   domain=bundle["domains"][service], summary=api.get("sade.summary") or "",
                   priority=decision.grade, access_scope=api["sade.access_scope"],
                   sources=[k for k, v in api["sade.sources"].items() if v],
                   calls=None if usage.get("reason") == "no_logs_for_service" else usage["calls"],
                   spec_status=api["sade.status"], commit=code.get("commit"),
                   code_location=select(code, ("file", "line", "handler")),
                   reasons=reason_labels(decision, "ko"), missing=needs(decision, "ko"),
                   rule_version=decision.rule_version, window=decision.quality.log_window.model_dump(by_alias=True),
                   scope_evidence=[select(e, ("source","disposition","scope","reason","environment","state","host","selected","response_from"))
                                   for e in api.get("sade.access_scope_evidence", [])],
                   fields=[dict(name=f["name"], direction=f["direction"], location=f["part"], type=f["type"],
                                sources=[s for s,v in f["in"].items() if v],
                                labels=f["sensitive"]["labels"]) for f in api["sade.fields"]],
                   trace_ids=[], edges=bundle["api_edges"].get(key, []))
        row.update(enrich({**api, **row}, PRIMARY, bundle["build_evidence"].get(service, [])))
        if identity[0] in ("partner-service", "ledger-service") and row.get("deployments"):
            comparison[ident] = enrich({**api, **row}, COMPARE, bundle["comparison_evidence"].get(service, []))["deployments"]
        records.append(row)
    domain_counts = Counter(a["domain"] for a in records)
    if len(records) != 1054 or domain_counts != EXPECTED:
        raise ValueError(f"Unexpected Inventory composition: {domain_counts}")
    lookup = {(a["service"],a["method"],a["path"]):a for a in records}
    cases = [dict(id=slug,title=title,description=desc,api_id=lookup[(svc,method,path)]["id"])
             for slug,title,desc,svc,method,path in CASES]
    by_id = {a["id"]:a for a in records}
    graph_nodes = {n["id"]: n for n in graph["nodes"]}
    traces = []
    for trace in bundle["traces"]:
        api_id = ids[trace["api_key"]]
        traces.append({**select(trace, ("id","label","edges")), "api_id":api_id})
        by_id[api_id]["trace_ids"].append(trace["id"])
        for step in trace["edges"]:
            origin = graph_nodes[step["from"]].get("client_origin") or {}
            if origin.get("scope") == "partner" and origin.get("partner_name"):
                by_id[api_id]["scope_evidence"].append(dict(source="log", scope="partner",
                    partner_name=origin["partner_name"], reason="관측 trace의 제휴사 대역", trace_id=trace["id"]))
    nodes = [select(n, ("id","type","label")) for n in graph["nodes"]]
    edges = []
    for e in graph["edges"]:
        sources = []
        if e.get("code"):
            sources.append("config" if e["kind"] == "route" else "code")
        if e.get("observed"):
            sources.append("log")
        edges.append({"from":e["source"], "to":e["target"], "label":e["kind"], "sources":sources})
    ledger = lookup[("ledger-service","POST","/internal/v1/ledger/entries")]
    return dict(run_id=PRIMARY, data_version=VERSION, ledger_api_id=ledger["id"], cases=cases, records=records,
                nodes=nodes, edges=edges, traces=traces, comparison=comparison)


def main():
    from data import build
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    doc = project(build())
    payload = json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=args.output.parent, delete=False) as stream:
        stream.write(payload)
        tmp = Path(stream.name)
    tmp.replace(args.output)
    print(f"{doc['run_id']} {len(doc['records'])} APIs sha256={sha256(payload).hexdigest()}")


if __name__ == "__main__":
    main()
