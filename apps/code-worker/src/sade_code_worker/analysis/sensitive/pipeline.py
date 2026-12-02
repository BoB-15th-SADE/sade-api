"""Code Scan declaration analysis and dev-v2 staging boundaries."""
import copy
from collections import Counter
from datetime import datetime

from sade_common import db
from sade_common.tables.code_sensitive import begin_analysis, digest, read_bundle, save_result, utc_time
from .validation import validate_bundle
from .extraction import extract
from .rules import classify, validate_config, safe_key
from .mapping import mapping_payload

ENGINE_VERSION = "sade-code-sensitive-1.0.10"


def analyze(bundle, rules, analysis_at, *, on_progress=None):
    """Pure analysis: returns report + normalized rule snapshot. Raises on invalid input."""
    instant = utc_time(analysis_at)
    cfg = validate_config(rules)
    diagnostics = []
    validate_bundle(bundle, diagnostics=diagnostics)
    if on_progress is not None:
        on_progress()
    docs = [("code_inventory.json", bundle["inventory"]),
            ("code_flow.json", bundle["flow"])]
    docs += [("OpenAPI/" + name + ".json", spec["x-sade"])
             for name, spec in sorted(bundle["openapi"].items())]
    issues = [{**copy.deepcopy(i), "artifact": name} for name, doc in docs for i in doc["scan"]["issues"]]
    issues.extend(diagnostics)
    statuses = [doc["scan"]["status"] for _, doc in docs]
    report = {"engine_version": ENGINE_VERSION, "rules_version": digest(cfg), "input_sha256": digest(bundle),
              "analysis_at": instant, "status": "completed", "issues": issues, "fields": []}
    if "failed" in statuses:
        report["status"] = "failed"
        return report, cfg
    extraction = extract(bundle, on_progress=on_progress)
    report["api_coverage"] = extraction.coverage
    report["issues"].extend(extraction.issues)
    day = datetime.fromisoformat(instant).date()
    for index, field in enumerate(extraction.fields):
        report["fields"].append(classify(field, cfg, day))
        if on_progress is not None and index % 256 == 0:
            on_progress()
    for declaration, result in zip(extraction.fields, report["fields"]):
        if result["state"] == "unresolved" and not declaration.unresolved:
            unsafe_name = any(safe_key(t) != str(t) for t in declaration.tokens if isinstance(t, str))
            report["issues"].append({"code": "FIELD_NAME_UNSUPPORTED" if unsafe_name else "FIELD_CONTEXT_UNRESOLVED",
                "artifact": declaration.sources[0]["artifact"], "at": declaration.sources[0]["at"],
                "detail": "Field name exceeds the existing classifier's supported metadata bounds." if unsafe_name else
                          "Declared field has no unambiguous semantic role; no type is inferred from neighboring names."})
    unresolved_by_api = Counter(f["target"]["inventory_at"] for f in report["fields"] if f["state"] == "unresolved")
    for scope in report["api_coverage"]:
        scope["unresolved_declarations"] = unresolved_by_api[scope["inventory_at"]]
    if "partial" in statuses or report["issues"] or any(f["state"] == "unresolved" for f in report["fields"]):
        report["status"] = "partial"
    return report, cfg


def _for_storage(bundle, report):
    if report["status"] == "failed":
        return []
    payload, issues = mapping_payload(bundle, report)
    report["issues"].extend(issues)
    if issues and report["status"] != "failed":
        report["status"] = "partial"
    # Conservative scope: an issue that cannot be assigned to one API affects
    # the whole target. Empty labels never imply complete inspection.
    report["coverage"] = {"status": report["status"],
        "apis_total": len(bundle["inventory"]["apis"]),
        "apis_processed": sum(a["processed"] for a in report.get("api_coverage", [])),
        "apis_unprocessed": len(bundle["inventory"]["apis"]) - sum(a["processed"] for a in report.get("api_coverage", [])),
        "inspected_declarations": len(report["fields"]),
        "unresolved_declarations": sum(f["state"] == "unresolved" for f in report["fields"]),
        "issue_codes": sorted({i["code"] for i in report["issues"]}),
        # APIs whose every declared field was classified: per API, so a gap elsewhere in the scan does not hide them
        "classified_apis": sorted(a["inventory_at"] for a in report.get("api_coverage", [])
                                  if a.get("processed") and not a.get("unresolved_declarations")
                                  and a["inventory_at"] not in _apis_with_issues(report["issues"]))}
    return payload


def _apis_with_issues(issues):
    """APIs an analysis issue names (`inventory_at`: a cycle, dynamic property names, a schema keyword the traversal
    does not follow). Some of their fields were not enumerated, so they are not counted as fully classified. Scan
    issues are not read here: a field they leave unknown is already an unresolved declaration."""
    return {item["inventory_at"] for item in issues if item.get("inventory_at")}


def after_code_scan(inventory, flow, openapi, *, inventory_id, rules, analysis_at, database_url=None, job_id=None):
    """Called by Code Scan owner with 1.0 output objects, after generation completes.

    openapi is keyed by exact service name, not a single document. There is no
    fallback that interprets the legacy 0.8 producer as the 1.0 contract.
    """
    bundle = copy.deepcopy(dict(inventory=inventory, flow=flow, openapi=openapi))
    with db.connect(database_url) as conn:
        execution = begin_analysis(conn, job_id)
    report, cfg = analyze(bundle, rules, analysis_at)
    payload = _for_storage(bundle, report)
    with db.connect(database_url) as conn:
        if read_bundle(conn, inventory_id, lock=True) != bundle:
            raise ValueError("Input files differ from the staged scan")
        result_id = save_result(conn, inventory_id, report, cfg, payload, job_id=job_id, execution=execution)
        adopted = conn.execute("SELECT analysis->'execution'->>'id' FROM staging.sensitive_result WHERE id=%s",
                               (result_id,)).fetchone()[0] == execution["id"]
    return dict(parent_id=str(inventory_id), sensitive_result_id=result_id,
                status=report["status"], field_count=len(payload), adopted=adopted)


def analyze_staged(parent_id, *, rules, analysis_at, database_url=None, job_id=None):
    """Classify an existing code_inventory row without rewriting scanned artifacts.

    The future sensitive_classify executor supplies the current rules snapshot.
    Queue claiming and reading ops.sensitive_rule remain that executor's boundary.
    """
    with db.connect(database_url) as conn:
        execution = begin_analysis(conn, job_id)
        bundle = read_bundle(conn, parent_id)
    report, cfg = analyze(bundle, rules, analysis_at)
    payload = _for_storage(bundle, report)
    with db.connect(database_url) as conn:
        if read_bundle(conn, parent_id, lock=True) != bundle:
            raise ValueError("Staged scan changed during classification")
        result_id = save_result(conn, parent_id, report, cfg, payload, job_id=job_id, execution=execution)
        adopted = conn.execute("SELECT analysis->'execution'->>'id' FROM staging.sensitive_result WHERE id=%s",
                               (result_id,)).fetchone()[0] == execution["id"]
    return dict(parent_id=str(parent_id), sensitive_result_id=result_id,
                status=report["status"], field_count=len(payload), adopted=adopted)
