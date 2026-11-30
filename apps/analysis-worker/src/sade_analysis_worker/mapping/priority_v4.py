"""Run-pinned v4 policy. Inputs are API-local source facts, not findings or a risk score."""

from collections import defaultdict
from copy import deepcopy
from datetime import datetime
from functools import cache

from sade_common.sensitive import builtin

RULE_VERSION = "api-priority-v4"


def comparable_sort_usage(window, calls, last_seen):
    """Only order APIs on traffic from their pinned observation window."""
    try:
        start, end = (datetime.fromisoformat(window[key]) for key in ("from", "to"))
        if start.tzinfo is None or end.tzinfo is None or end < start:
            return None, None
        if last_seen is not None:
            last = datetime.fromisoformat(last_seen)
            if last.tzinfo is None or not start <= last <= end:
                return None, None
    except (KeyError, TypeError, ValueError):
        return None, None
    return calls, last_seen

MATRIX = {
    "high": {"public": "P2", "partner": "P2", "unknown": "P3"},
    "medium": {"public": "P2", "partner": "P3", "unknown": "P3"},
    "low": {"public": "P3", "partner": "P3", "unknown": None},
    "unknown": {"public": "P3", "partner": "P3", "unknown": None},
}


@cache
def type_impacts():
    # SADE defaults. Classifier severity and the company-specific type name are not impact ratings.
    high = {"rrn", "foreign_id", "driver_license", "passport"}
    result = {"credential": "high"}
    for spec in builtin()["types"]:
        if spec["category"] == "credential" or spec["id"] in high:
            result[spec["id"]] = "high"
        elif spec["category"] in ("personal", "financial"):
            result[spec["id"]] = "medium"
    return result


def evaluate_priority_v4(facts, *, o_rules=None):
    """Materialize the matrix and floors. P4 is disabled; observations are scoped to this run."""
    result = deepcopy(facts)
    assessment = result["assessment"]
    signal = result["signals"]
    impact, reach = assessment["impact"], assessment["reachability"]
    matrix = MATRIX[impact][reach]
    rules = []
    grades = []
    if matrix:
        grades.append(matrix)
        rules.append("V4_MATRIX")
    if signal["U"] is True:
        grades.append("P2")
        rules.append("P2_URL_CREDENTIAL")
    if (reach in ("public", "partner") and assessment["code_anonymous"] is True
            and (assessment["sort"]["db_write"] is True or assessment["sensitive_response"])):
        grades.append("P2")
        rules.append("P2_EXTERNAL_ANONYMOUS_CHANGE_OR_RESPONSE")
    if assessment["auth_conflict_direction"] is not None:
        grades.append("P3")
        rules.append("P3_AUTH_CONFLICT")
    if any(value is True for value in assessment["management"].values()):
        grades.append("P3")
        rules.append("P3_MAINTENANCE")
    if signal["O"] is True:
        joint = {"LOG_EXTERNAL_HTTP_SENSITIVE": "P1_EXTERNAL_HTTP_SENSITIVE",
                 "LOG_CONFIRMED_URL_CREDENTIAL": "P1_URL_LONG_CREDENTIAL"}
        rules = sorted({joint[e["code"]] for e in result["evidence"]
                        if e["signal"] == "O" and e["value"] is True and e["source"] == "log"
                        and e["kind"] == "observation" and e["code"] in joint})
        if not rules or o_rules is not None and sorted(o_rules) != rules:
            raise ValueError("Missing or inconsistent qualified P1 observation")
        grades.append("P1")
    grade = min(grades, default=None)
    assessment.update(matrix_rank=matrix, applied_rules=rules)
    result.update(grade=grade, status="evaluated" if grade else "unassessed", provisional=False,
                  matched_rules=rules, rule_version=RULE_VERSION, evidence_version="priority-evidence-v1")
    return result


def link_decision_reasons(result, typed, observed_responses):
    """Pin the actual contributors for each decision, separately from the full evidence ledger."""
    assessment = result["assessment"]
    evidence = result["evidence"]

    def selected(code):
        return [e for e in evidence if e["code"] == code]

    def positives(signal):
        return [e for e in evidence if e["signal"] == signal and e["value"] is True]

    scope = positives("E")
    writes = selected("API_LINKED_DB_MUTATION")
    taints = selected("VERIFIED_SENSITIVE_DB_VALUE_FLOW")
    impact = assessment["impact"]
    data = [e for e in typed if type_impacts().get(e["type_id"]) == impact]
    if taints:
        linked_ids = {i for reason in result["reasons"] if reason["code"] == "VERIFIED_SENSITIVE_DB_VALUE_FLOW"
                      for i in reason["evidence_ids"]}
        data += [e for e in evidence if e["id"] in linked_ids]
    if impact == "low":
        data += selected("COMPLETED_SENSITIVE_CLASSIFICATION_NEGATIVE")
    if impact == "high" and not data:
        data += positives("U")

    auth = selected("CODE_AUTH_DECLARATION")
    urls = positives("U")
    responses = selected("SENSITIVE_RESPONSE_DECLARATION") + observed_responses
    proof = {
        "V4_MATRIX": data + scope,
        "P2_URL_CREDENTIAL": urls,
        "P2_EXTERNAL_ANONYMOUS_CHANGE_OR_RESPONSE": scope + [e for e in auth if e["value"] is True] + writes + responses,
        "P3_AUTH_CONFLICT": positives("H") + [e for e in auth + selected("SPEC_EFFECTIVE_SECURITY") if e["value"] is not None],
        "P3_MAINTENANCE": positives("D"),
        "P1_EXTERNAL_HTTP_SENSITIVE": [e for e in positives("O") if e["code"] == "LOG_EXTERNAL_HTTP_SENSITIVE"],
        "P1_URL_LONG_CREDENTIAL": [e for e in positives("O") if e["code"] == "LOG_CONFIRMED_URL_CREDENTIAL"],
    }
    for rule in result["matched_rules"]:
        contributors = proof[rule]
        result["reasons"].append({"code": rule,
                                  "signals": sorted({e["signal"] for e in contributors}),
                                  "evidence_ids": list(dict.fromkeys(e["id"] for e in contributors))})


def flow_matches_inventory(bundle):
    """Independent files need a shared identity; staged pairs are joined by scan_id in read_main."""
    inv, flow = bundle.code_inventory or {}, bundle.code_flow or {}
    ir, fr = inv.get("repo") or {}, flow.get("repo") or {}
    left, right = (inv.get("scan") or {}).get("id"), (flow.get("scan") or {}).get("id")
    if left and right and left != right:
        return False
    if any(ir.get(k) and fr.get(k) and ir[k] != fr[k] for k in ("name", "commit")):
        return False
    if "scan_root" in ir and "scan_root" in fr and ir["scan_root"] != fr["scan_root"]:
        return False
    if left and left == right:
        return True
    # The same commit may contain multiple scope roots in a monorepo.
    if (ir.get("commit") and ir["commit"] == fr.get("commit") and ir.get("name")
            and ir["name"] == fr.get("name") and "scan_root" in ir and "scan_root" in fr):
        return True
    return ((bundle.code_input_ref or "").startswith("staging.code_inventory:")
            and (bundle.code_flow_input_ref or "").startswith("staging.code_flow:"))


def index_api_edges(inputs, names):
    """Index once per run. Keep original edge offsets to resolve evidence in the pinned scan."""
    by_api = defaultdict(list)
    for bundle in inputs.codes():
        flow = bundle.code_flow or {}
        if not flow or not flow_matches_inventory(bundle):
            continue
        nodes = flow.get("nodes") or {}
        for node in nodes.values():
            if node.get("kind") == "service" and node.get("name"):
                by_api[id(flow), names.group(node["name"]), "scope"] = True
        for offset, edge in enumerate(flow.get("edges") or []):
            origin = edge.get("entry_api") or {}
            owner = (nodes.get(edge.get("from")) or {}).get("name")
            if owner and origin.get("method") and origin.get("path") and (
                    not origin.get("service") or names.group(origin["service"]) == names.group(owner)):
                key = (id(flow), names.group(owner), origin["method"], origin["path"])
                by_api[key].append((offset, edge))
            elif owner and not edge.get("entry_origin") and edge.get("kind") == "database_access":
                by_api[id(flow), names.group(owner), "unattributed_db"] = True
    return by_api


def static_relations(entry, by_api, classified, field_evidence, add, missing, *, bounded_negative=False):
    """A value-flow promotion requires one typed request field and its exact attributed DB write site."""
    from .priority import _location_ok

    destinations = set()
    any_write = linked = False
    complete = bool(entry.codes)
    write_scope = len(entry.codes) == 1
    for ref in entry.codes:
        inventory = ref.inputs.code_inventory or {}
        scan_id = (inventory.get("scan") or {}).get("id") or "unknown"
        flow = ref.inputs.code_flow or {}
        if ((inventory.get("scan") or {}).get("status") != "completed"
                or (flow.get("scan") or {}).get("status") != "completed"
                or not isinstance(flow.get("edges"), list)):
            complete = False
        if flow and not flow_matches_inventory(ref.inputs):
            complete = False
            missing.append("flow_source_identity_unconfirmed")
            continue
        writes = defaultdict(list)
        key = (id(flow), entry.group, ref.api["method"], ref.api["path"])
        if (not by_api.get((id(flow), entry.group, "scope")) or by_api.get((id(flow), entry.group, "unattributed_db"))
                or not _location_ok(ref.api.get("code")) or (flow.get("scan") or {}).get("issues")):
            write_scope = False
        for index, edge in by_api.get(key, ()):
            destination = edge.get("to")
            if destination and edge.get("resolution") == "resolved":
                destinations.add((scan_id, destination))
            else:
                complete = False
            if edge.get("kind") != "database_access" or (edge.get("database") or {}).get("operation") not in ("write", "read_write"):
                if edge.get("kind") == "database_access" and (edge.get("database") or {}).get("operation") != "read":
                    write_scope = False
                continue
            any_write = True
            edge_id = add("W", True, "code", "declaration", ref.inputs.code_flow_input_ref or "code_flow:" + str(scan_id),
                f"/edges/{index}", "API_LINKED_DB_MUTATION")
            for loc in edge.get("evidence") or []:
                if _location_ok(loc):
                    writes[loc["file"], loc["line"]].append(edge_id)
        quality = ref.inputs.code_analysis or {}
        sensitive_ref = ref.inputs.code_sensitive_input_ref or (
            "staging.sensitive_result:" + str(quality["result_id"]) if quality.get("result_id")
            else "code_sensitive:" + str(scan_id))
        request_fields = defaultdict(dict)
        for source, origin, pointer, item in classified:
            path = item.get("field_path")
            if (source == "code" and origin == sensitive_ref and item.get("direction") == "request"
                    and isinstance(path, list) and path and all(isinstance(part, str) for part in path)):
                for label in item.get("labels") or []:
                    request_fields[".".join(path)][label] = field_evidence[origin, pointer, label]
        taint = (ref.api.get("code") or {}).get("privacy_taint") or {}
        if taint.get("status") not in ("partial", "complete"):
            continue
        for index, finding in enumerate(taint.get("findings") or []):
            src, sink = finding.get("source") or {}, finding.get("sink") or {}
            if (sink.get("kind") != "database" or sink.get("guessed") or
                    sink.get("operation") not in ("write", "read_write") or not _location_ok(src)
                    or (sink.get("file"), sink.get("line")) not in writes):
                continue
            source_ids = request_fields.get(src.get("field"), {})
            labels = source_ids.keys() & set(src.get("types") or [])
            for label in sorted(labels):
                if type_impacts().get(label) == "medium":
                    linked = True
                    add("W", True, "code", "inference", ref.inputs.code_input_ref or "code:" + str(scan_id),
                        f"/apis/{ref.index}/code/privacy_taint/findings/{index}", "VERIFIED_SENSITIVE_DB_VALUE_FLOW",
                        type_id=label, related=[source_ids[label], *writes[sink["file"], sink["line"]]])
    write = any_write or None
    if bounded_negative and write is None and write_scope and complete:
        ref = entry.codes[0]
        add("W", False, "code", "inference", ref.inputs.code_flow_input_ref or
            "code_flow:" + str(ref.inputs.code_flow["scan"].get("id") or "unknown"), "/edges", "API_DB_WRITE_ABSENT_IN_SCOPE")
        write = False
    return write, linked, len(destinations) if complete else None
