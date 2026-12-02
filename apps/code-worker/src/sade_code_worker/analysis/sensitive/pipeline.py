"""Code Scan declaration analysis and dev-v2 staging boundaries."""
import copy
import re
from collections import Counter
from datetime import datetime

from sade_common import db
from sade_common.tables.code_sensitive import begin_analysis, digest, read_bundle, save_result, utc_time
from .validation import validate_bundle
from .extraction import extract
from .rules import classify, validate_config, safe_key
from .mapping import mapping_payload

ENGINE_VERSION = "sade-code-sensitive-1.0.11"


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
    unread = _apis_with_issues(report["issues"], len(bundle["inventory"]["apis"]))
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
                                  and a["inventory_at"] not in unread)}
    return payload


# Issues that leave every field of an API known: the commit and its history, the service name, who may call it, a
# media type or status code whose body was still read.
FIELDS_KNOWN = frozenset({"COMMIT_UNKNOWN", "API_HISTORY_UNAVAILABLE", "SERVICE_NAME_FALLBACK",
                          "ACCESS_DECLARATION_UNRESOLVED", "ACCESS_ARGUMENTS_UNRESOLVED", "MEDIA_TYPE_UNRESOLVED",
                          "RESPONSE_STATUS_UNRESOLVED", "PLAIN_PHP_MAPPING"})
# Scan-wide issues about the fields of every API (a global response interceptor, a shared response helper).
FIELDS_SCAN_WIDE = frozenset({"TYPE_UNRESOLVED", "RESPONSES_UNRESOLVED", "REQUEST_BODY_UNRESOLVED",
                              "PARAMETERS_PARTIAL", "RESPONSE_HEADERS_UNRESOLVED", "EXCEPTION_RESPONSE_UNRESOLVED"})
_SHARED = re.compile(r"\(applies to \d+ APIs: ([^)]*)\)")


def _apis_with_issues(issues, apis_total):
    """Inventory API pointers whose fields an issue may have left unread, so they are not counted as fully classified.

    An issue names its API by `inventory_at` (analysis) or by a pointer under /apis/N (scan and mapping). A scan
    issue one wrapper shares is reported on its first API and lists the others in its detail (all of them when the
    list is cut short). A scan-wide issue about fields counts for every API."""
    every = {f"/apis/{i}" for i in range(apis_total)}
    named = set()
    for item in issues:
        if item.get("inventory_at"):
            named.add(item["inventory_at"])
            continue
        if item.get("artifact", "code_inventory.json") != "code_inventory.json" or item.get("code") in FIELDS_KNOWN:
            continue
        at = str(item.get("at") or "")
        if at.startswith("/apis/"):
            named.add("/".join(at.split("/")[:3]))
            shared = _SHARED.search(str(item.get("detail") or ""))
            if shared:
                if "…" in shared.group(1):
                    return every
                named.update("/" + part.strip().lstrip("/") for part in shared.group(1).split(","))
        elif at in ("", "/apis") and item.get("code") in FIELDS_SCAN_WIDE:
            return every    # a type under /$defs is not here: the fields that use it are unresolved declarations
    return named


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
