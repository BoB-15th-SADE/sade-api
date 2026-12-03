"""Build the immutable bank snapshot using the same pure CodeScan, classification and Mapper stages as a run."""
from collections import defaultdict
import re

from sade_analysis_worker.mapping import MappingInputs, SpecUpload, build_results
from sade_code_worker.analysis.sensitive.pipeline import analyze, _for_storage
from sade_code_worker.analysis.sensitive.uploaded import analyze_uploaded_spec
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

from evidence import COMPARE, ORGANIZATION, workflow_files
from .catalog import DOMAINS, RUN, catalogue
from .observations import ENV, PARTNER_NAME, WINDOW, collect, trace_views
from .sources import code_commit, source_files, specification

def _service_inputs(service, ops, run_id, staging=None):
    repo = f"{ORGANIZATION}/{service}"
    files = source_files(service, ops)
    commit = code_commit(files)
    receipts = workflow_files(service,commit,repo,[(op.method,op.path) for op in ops if op.code], run_id=run_id)
    snapshot = SourceSnapshot(repo, "https://source.bank.example/"+repo, commit, None, {**files, **receipts},
                              workflow_evidence_files=frozenset(receipts))
    artifacts = scan_snapshot(snapshot, run_id+"-"+service)
    inv,flow = artifacts["code_inventory.json"], artifacts["code_flow.json"]
    docs = {p[8:-5]: doc for p,doc in artifacts.items() if p.startswith("OpenAPI/")}
    bundle = {"inventory":inv,"flow":flow,"openapi":docs}
    report,rules = analyze(bundle, {}, WINDOW["to"])
    payload = _for_storage(bundle, report)
    code = MappingInputs(run_id, code_inventory=inv,code_flow=flow,code_sensitive=payload,
                         generated_specs=list(docs.values()),code_analysis=report["coverage"],
                         code_input_ref=f"code:{service}@{commit}",code_flow_input_ref=f"flow:{service}@{commit}")
    document = specification(service,ops)
    spec_report, _, sensitive = analyze_uploaded_spec({"document":document,"service":service,"original_bytes":None},{},WINDOW["to"])
    upload = SpecUpload(service,document,sensitive,spec_report["coverage"], input_ref="official-spec:"+service)
    if staging is not None:
        staging.append({"service": service, "bundle": bundle, "code_report": report,
                        "rules": rules, "code_labels": payload, "spec": document,
                        "spec_report": spec_report, "spec_labels": sensitive})
    return code,upload

def _api_edges(flow):
    result = defaultdict(list)
    for edge in flow["edges"]:
        keys = {a["from_api"] for a in edge["apis"] if a.get("from_api")}
        for table in edge["tables"]:
            keys.update(table.get("by_api") or [])
        for key in sorted(keys):
            # An observed service edge alone never demonstrates which API made the call.
            if edge.get("code"):
                result[key].append({"from":edge["source"],"to":edge["target"], "label":edge["kind"],"sources":["code"]})
    return result

def build(run_id=RUN, *, native=False):
    staging = [] if native else None
    earlier = [] if native else None
    operations = catalogue()
    by_service = defaultdict(list)
    for op in operations:
        by_service[op.service].append(op)
    codes, specs = [], []
    for service, ops in by_service.items():
        code, spec = _service_inputs(service,ops,run_id,staging)
        codes.append(code)
        specs.append(spec)
    log_inventory,log_flow,events = collect(operations,run_id)
    settings = {"internal_networks":["10.0.0.0/8"],
                "partner_ips":[{"name":PARTNER_NAME,"cidr":"198.51.100.0/24"}],
                "service_aliases":[], "context_paths":[],
                "address_services":[{"address":s,"service":s} for s in by_service],
                "gateway_rules":[{"service":"partner-service","prefix":"/open-banking","rewrite_to":"/open-banking"},
                                 {"service":"transfer-service","prefix":"/v1/transfers","rewrite_to":"/v1/transfers"},
                                 {"service":"identity-service","prefix":"/v1/identity","rewrite_to":"/v1/identity"}]}
    inputs = MappingInputs(run_id,code_bundles=codes,spec_uploads=specs,log_inventory=log_inventory,log_flow=log_flow,
                           settings=settings,settings_version=1,log_input_ref="bank-access-v1")
    inventory, flow = build_results(inputs)
    rows = inventory["sade.apis"]
    expected = {(op.service,op.method,op.path) for op in operations}

    def key(identity):
        return *identity[:2],re.sub(r"\{[^}]+\}","{}",identity[2])
    got = {(r["sade.service"],r["http.request.method"],r["sade.path_key"]) for r in rows}
    expected = {key(identity) for identity in expected}
    if got != expected or len(rows) != 1054:
        raise ValueError(f"Inventory count {len(rows)}. Missing {sorted(expected-got)[:8]}, extra {sorted(got-expected)[:8]}")
    traces = trace_views(flow,events)
    related = _api_edges(flow)
    native = {(e["source"], e["target"]):e for e in flow["edges"]}
    by_key = {a["sade.api_key"]:a for a in rows}
    for trace in traces:
        for e in trace["edges"]:
            edge = next((r for r in related[trace["api_key"]] if r["from"]==e["from"] and r["to"]==e["to"]), None)
            native_edge = native[e["from"], e["to"]]
            sources = ["log"]
            if native_edge["kind"] == "route" and native_edge.get("code") and any(
                    p["source"] == "code" for p in by_key[trace["api_key"]]["sade.access_scope_evidence"]):
                sources.append("config")
            if edge:
                edge["sources"] = list(dict.fromkeys([*edge["sources"], *sources]))
            else:
                related[trace["api_key"]].append({"from":e["from"],"to":e["to"],"label":native_edge["kind"],"sources":sources})
    evidence = {s: c.code_inventory.get("build_evidence", []) for s, c in zip(by_service, codes)}
    comparison = {}
    for svc in ("ledger-service","partner-service"):
        revisited, _ = _service_inputs(svc, by_service[svc], COMPARE, earlier)
        comparison[svc] = revisited.code_inventory.get("build_evidence", [])
    result = {"inventory":inventory,"flow":flow,"domains":DOMAINS,"traces":traces,"api_edges":dict(related),
            "build_evidence": evidence, "comparison_evidence": comparison}
    if native:
        result["native"] = {"services": staging, "comparison": earlier, "settings": settings,
                            "log_inventory": log_inventory, "log_flow": log_flow, "events": events,
                            "window": WINDOW}
    return result
