"""Management priority ladder. Only evidence contributing to the winning tier is used for ordering."""
from copy import deepcopy

RULE_VERSION = "api-priority-v5"
EVIDENCE_VERSION = "priority-evidence-v2"
AMBIGUOUS_OFFICIAL_SCOPE = "ambiguous_official_scope"
METHOD_APP_REACH_UNCONFIRMED = "method_app_reach_unconfirmed"
ONE_SIDED_AUTH_COMPARISON = "one_sided_auth_comparison"
PAIRED_AUTH_UNRESOLVED = "paired_auth_unresolved"
PAIRED_FIELDS_UNRESOLVED = "paired_fields_unresolved"


def assess_ladder(facts):
    """Return winning tier and proof references. Unknown values are never negative observations."""
    a = facts["assessment"]
    s = facts["signals"]
    ledger = facts["evidence"]
    reasons = {reason["code"]: reason["evidence_ids"] for reason in facts["reasons"]}
    def refs(*codes, value=True):
        return [e["id"] for e in ledger if e["code"] in codes and e["value"] is value]

    scope = refs("VERIFIED_API_ACCESS_SCOPE")
    data = reasons.get("LADDER_DATA_BASIS", [])
    response = reasons.get("LADDER_RESPONSE_BASIS", [])
    anon = refs("CODE_AUTH_DECLARATION")
    writes = refs("API_LINKED_DB_MUTATION")
    comparison = reasons.get("AUTH_DECLARATIONS_COMPARED", [])
    auth = a["code_anonymous"]
    external = a["reachability"] in ("public", "partner")
    impact = a["impact"]
    write = a["sort"]["db_write"]
    checks = {c["code"]: c for c in a["checks"]}
    hits = {}

    def hit(rule, ids):
        hits[rule] = list(dict.fromkeys(ids))

    if s["O"] is True:
        for code, rule in (("LOG_EXTERNAL_HTTP_SENSITIVE", "P1_EXTERNAL_HTTP_SENSITIVE"),
                           ("LOG_CONFIRMED_URL_CREDENTIAL", "P1_URL_LONG_CREDENTIAL")):
            if ids := refs(code):
                hit(rule, ids)
        if not hits:
            raise ValueError("P1 requires a qualified same-observation result")
        return "P1", hits

    if s["U"] is True:
        hit("P2_URL_CREDENTIAL", refs("LOG_URL_CREDENTIAL", "URL_CREDENTIAL_DECLARATION"))
    if external and impact == "high":
        hit("P2_EXTERNAL_HIGH_IMPACT", scope + data)
    if external and auth is True and (a["sensitive_response"] or write is True):
        hit("P2_EXTERNAL_ANONYMOUS_CHANGE_OR_RESPONSE", scope + anon + writes + response)
    if hits:
        return "P2", hits

    if external and impact == "medium":
        hit("P3_EXTERNAL_MEDIUM_IMPACT", scope + data)
    if not external and impact == "high":
        hit("P3_HIGH_IMPACT_UNKNOWN_REACH", data)
    if a["auth_conflict_direction"] == "code_weaker":
        hit("P3_AUTH_CONFLICT", comparison)
    gaps = refs("OFFICIAL_REGISTRATION_COMPARISON", "OFFICIAL_FIELD_COMPARISON", "APP_REACHED_UNREGISTERED_API")
    if a["auth_conflict_direction"] == "code_stricter":
        gaps += reasons.get("STRICTER_CODE_AUTH_ALIGNMENT", comparison)
    if gaps:
        hit("P3_MAINTENANCE", gaps)
    if http := refs("LOG_EXTERNAL_HTTP"):
        hit("P3_EXTERNAL_HTTP", http)
    if hits:
        return "P3", hits

    if external and auth is None and (write is True or a["sensitive_response"]):
        hit("P4_CHECK_AUTH", scope + writes + response)
    if external and auth is True and write is None:
        hit("P4_CHECK_WRITE", scope + anon)
    if external and impact == "unknown":
        hit("P4_CHECK_DATA", scope + refs("LOG_PARTIAL_SENSITIVE_INSPECTION", value=None))
    if not external and (impact == "medium" or auth is True and (write is True or a["sensitive_response"])):
        hit("P4_CHECK_REACHABILITY", data + (anon + writes + response if auth is True else []))
    auth_check = checks["authentication_comparison"]["reason"]
    if auth_check == ONE_SIDED_AUTH_COMPARISON or (auth_check == PAIRED_AUTH_UNRESOLVED and impact != "unknown"):
        hit("P4_CHECK_AUTH_COMPARISON", refs("CODE_AUTH_DECLARATION", "SPEC_EFFECTIVE_SECURITY") +
            refs("CODE_AUTH_DECLARATION", "SPEC_EFFECTIVE_SECURITY", "OFFICIAL_REGISTRATION_COMPARISON", value=False))
    if checks["management_fields"]["reason"] == PAIRED_FIELDS_UNRESOLVED:
        hit("P4_CHECK_FIELD_COMPARISON", refs("OFFICIAL_REGISTRATION_COMPARISON", value=False))
    if checks["management_registration"]["reason"] == METHOD_APP_REACH_UNCONFIRMED:
        hit("P4_CHECK_METHOD_REACH", reasons.get("OFFICIAL_PATH_METHOD_DIFFERENCE", []))
    if hits:
        return "P4", hits

    # A bounded negative field inspection is necessary for P5. Identity alone, or a method
    # declaration alone, cannot clear any of the upper tiers. A required login closes the
    # anonymous-write branch; otherwise require a negative write check in the analyzed scope.
    bounded = auth is False or write is False
    if impact == "low" and bounded and checks["management_registration"]["reason"] != AMBIGUOUS_OFFICIAL_SCOPE:
        proof = data + refs("CODE_AUTH_DECLARATION", "API_DB_WRITE_ABSENT_IN_SCOPE", value=False)
        proof += refs("OFFICIAL_REGISTRATION_COMPARISON", "OFFICIAL_FIELD_COMPARISON", value=False)
        hit("P5_CHECKS_COMPLETE", proof)
        return "P5", hits
    return None, {}


def evaluate_priority_v5(facts):
    out = deepcopy(facts)
    grade, rules = assess_ladder(out)
    a = out["assessment"]
    a.update(matrix_rank=None, applied_rules=list(rules))
    out.update(grade=grade, status="evaluated" if grade else "unassessed", provisional=False,
               matched_rules=list(rules), rule_version=RULE_VERSION, evidence_version=EVIDENCE_VERSION)
    by_id = {item["id"]: item for item in out["evidence"]}
    out["reasons"] = [r for r in out["reasons"] if not r["code"].startswith(("P1_", "P2_", "P3_", "P4_", "P5_"))]
    basis = set()
    for code, ids in rules.items():
        if not ids:
            raise ValueError(f"No evidence for ladder decision {code}")
        basis.update(by_id[i]["kind"] for i in ids)
        out["reasons"].append(dict(code=code, signals=sorted({by_id[i]["signal"] for i in ids}), evidence_ids=ids))
    a["sort"]["evidence_basis"] = next((kind for kind in ("observation", "declaration", "inference") if kind in basis), None)
    return out
