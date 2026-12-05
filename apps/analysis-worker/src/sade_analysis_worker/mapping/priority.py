"""Run-pinned API management priority. Declarations are not runtime enforcement.

The evaluator consumes tri-state facts only; normalization below retains the
canonical mapper's source references and never correlates independent events.
"""
from copy import deepcopy
from functools import lru_cache
from itertools import product
from pathlib import PurePosixPath
import re

from .exposure import code_way_in
from .priority_v4 import comparable_sort_usage, evaluate_priority_v4, static_relations, type_impacts
from .priority_v5 import RULE_VERSION, evaluate_priority_v5
from . import priority_v5 as ladder_rules
EVIDENCE_VERSION = "priority-evidence-v1"
SIGNALS = ("S", "E", "H", "U", "M", "O", "D")
CONTEXT = ("public_access", "anonymous_allowed", "W", "T", "F")
DECISION_KEYS = SIGNALS + CONTEXT[:3]


def tri_and(*values):
    return False if any(v is False for v in values) else None if None in values else True


def tri_or(values):
    values = list(values)
    return True if any(v is True for v in values) else None if not values or None in values else False


def _valid(values):
    s, e, h, u, m, o, d, public, anonymous, write = values
    return (not (u or o) or s) and (not public or e) and m == (public and anonymous and write)


# At most 1024 worlds, built once. T/F/R never participate in priority ranking.
WORLDS = tuple(v for v in product((False, True), repeat=len(DECISION_KEYS)) if _valid(v))


def _rank(v):
    s, e, h, u, m, o, d = v[:7]
    return 1 if o else 2 if (s and e) or u or m or (h and (s or e)) else 3 if s or e or h or d else 4


@lru_cache(maxsize=8192)
def _possible_rank(values):
    ranks = [_rank(world) for world in WORLDS if all(v is None or v == w for v, w in zip(values, world))]
    if not ranks:
        raise ValueError("Contradictory priority facts")
    return min(ranks)


def evaluate_priority(facts, *, o_rules=None):
    """Pure, deterministic api-priority-v1 evaluation; never resolves missing facts as false."""
    out = deepcopy(facts)
    signals, context = out["signals"], out["context"]
    if set(signals) != set(SIGNALS) or set(context) != set(CONTEXT):
        raise ValueError("Invalid priority fact keys")
    if any(v is not None and type(v) is not bool for v in (*signals.values(), *context.values())):
        raise ValueError("Priority facts must be Boolean or null")
    if any(signals[k] is True and signals["S"] is not True for k in ("U", "O")):
        raise ValueError("Qualified credential/observation requires sensitive evidence")
    if signals["M"] is True and any(outcome is not True for outcome in (
            signals["E"], context["public_access"], context["anonymous_allowed"], context["W"])):
        raise ValueError("Mutation condition requires its complete conjunction")
    values = tuple(signals.get(k, context.get(k)) for k in DECISION_KEYS)
    possible = _possible_rank(values)
    s, e, h, u, m, o, d = (signals[k] is True for k in SIGNALS)
    if o:
        # The normalizer supplies the qualified joint branch, never S x T.
        rules = list(o_rules) if o_rules is not None else [
            "P1_URL_LONG_CREDENTIAL" if u and (context["T"] is not True or not e)
            else "P1_EXTERNAL_HTTP_SENSITIVE"]
        if not rules or not set(rules) <= {"P1_EXTERNAL_HTTP_SENSITIVE", "P1_URL_LONG_CREDENTIAL"}:
            raise ValueError("Invalid qualified observation branch")
        rank = 1
    elif (s and e) or u or m or (h and (s or e)):
        rank = 2
        rules = [name for yes, name in (
            (s and e, "P2_SENSITIVE_EXTERNAL"), (u, "P2_URL_CREDENTIAL"),
            (m, "P2_PUBLIC_ANON_WRITE"), (h and (s or e), "P2_AUTH_CONFLICT")) if yes]
    elif s or e or h or d:
        rank = 3
        rules = [name for yes, name in ((s, "P3_SENSITIVE"), (e, "P3_EXTERNAL"),
            (h, "P3_AUTH_CONFLICT"), (d, "P3_MAINTENANCE")) if yes]
    elif out["quality"]["status"] == "complete" and possible == 4 and all(signals[k] is False for k in ("S", "E", "H", "D")):
        rank, rules = 4, ["P4_EVALUATED_NEGATIVE"]
    else:
        rank, rules = None, []
    provisional = rank is not None and possible < rank
    out.update(grade=f"P{rank}" if rank else None, matched_rules=rules,
        status="unassessed" if rank is None else "provisional" if provisional else "evaluated",
        provisional=provisional, rule_version="api-priority-v1", evidence_version=EVIDENCE_VERSION)
    out["missing_inputs"] = sorted(set(out.get("missing_inputs", [])) | {
        k for k, v in {**signals, **context}.items() if v is None})
    out.setdefault("evidence", [])
    out.setdefault("reasons", [])
    return out


def _location_ok(value):
    return (isinstance(value, dict) and isinstance(value.get("file"), str)
        and bool(value["file"]) and not PurePosixPath(value["file"]).is_absolute()
        and "\\" not in value["file"] and ":" not in value["file"]
        and ".." not in PurePosixPath(value["file"]).parts
        and type(value.get("line")) is int and value["line"] >= 1)


# Scan issues that say nothing about who may call an API: types, fields and responses, the commit and its history,
# the service name. Any other issue, wherever it points, may hide a guard (an unread plugin, middleware, security file or
# route wrapper; a wrapper issue shared by many APIs is reported on the first of them only).
NOT_ACCESS_ISSUES = frozenset({
    "TYPE_UNRESOLVED", "RESPONSES_UNRESOLVED", "MEDIA_TYPE_UNRESOLVED", "RESPONSE_STATUS_UNRESOLVED",
    "RESPONSE_HEADERS_UNRESOLVED", "EXCEPTION_RESPONSE_UNRESOLVED", "REQUEST_BODY_UNRESOLVED", "PARAMETERS_PARTIAL",
    "PATH_PARAMETER_UNMATCHED", "COMMIT_UNKNOWN", "API_HISTORY_UNAVAILABLE", "SERVICE_NAME_FALLBACK",
    "PLAIN_PHP_MAPPING"})


# Scan-wide issues about which routes exist or under what prefix. With file-based routes (Next.js) who may call an API
# is decided by its own route file and middleware, which the scanner reads per API (auth_evidence), so these do not
# hide a guard of an API that was found.
ROUTE_LIST_ISSUES = frozenset({"API_MAPPING_UNRESOLVED", "PATH_PREFIX_UNRESOLVED"})
# Unread access declarations and security configuration: one wrapper or filter may guard many APIs and the scanner does
# not always say which, so these count wherever they point.
GUARD_ISSUES = frozenset({"ACCESS_DECLARATION_UNRESOLVED", "ACCESS_ARGUMENTS_UNRESOLVED", "SECURITY_UNRESOLVED"})
# "(applies to 3 APIs: /apis/4, /apis/9, …)": a wrapper issue reported on its first API names the others.
_SHARED = re.compile(r"\(applies to \d+ APIs: ([^)]*)\)")


def access_unread(ref) -> bool:
    """Whether the scan left something unread that may decide who calls this API: an issue outside NOT_ACCESS_ISSUES
    that names this API, that names no API at all, or that is about a guard (GUARD_ISSUES). Any other issue on another
    API (and not shared with this one) says nothing about this one, so a gap elsewhere in the repository does not turn
    this API's answer into "unknown".

    Only "anyone may call it" waits on this. Protection found on the API itself is used whatever else is unread."""
    issues = ((ref.inputs.code_inventory or {}).get("scan") or {}).get("issues") or []
    me = f"/apis/{ref.index}"
    file_routed = (ref.api.get("code") or {}).get("next_route") is not None
    for issue in issues:
        code = issue.get("code")
        if code in NOT_ACCESS_ISSUES:
            continue
        at = str(issue.get("at") or "")
        if at.startswith("/apis/") and code not in GUARD_ISSUES:
            named = {"/".join(at.split("/")[:3])}
            if shared := _SHARED.search(str(issue.get("detail") or "")):
                if "…" in shared.group(1):
                    return True
                named.update("/" + part.strip().lstrip("/") for part in shared.group(1).split(","))
            if me in named:
                return True
            continue
        if file_routed and code in ROUTE_LIST_ISSUES:
            continue
        return True
    return False


def code_anonymous(ref):
    """Interpret supported local declaration families; other scopes never cancel protection.

    Found protection is used whatever else the scan missed. "Anyone may call it" also needs nothing unread about
    this API's access (access_unread)."""
    inventory = ref.inputs.code_inventory or {}
    scan = inventory.get("scan") or {}
    if scan.get("status") not in ("completed", "complete", "done", "success", "partial"):
        return None
    open_ok = not access_unread(ref)
    code = ref.api.get("code") or {}
    if evidence := code.get("auth_evidence"):
        mode = evidence.get("mode")
        checks = [check for check in evidence.get("checks") or [] if _location_ok(check)]
        declarations = [item for item in evidence.get("declarations") or [] if _location_ok(item.get("source"))]
        if mode == "required" and any(check.get("kind") in ("401", "403") for check in checks):
            return False
        # A check that ends the request (exit, redirect to login) when the credential is missing also requires it.
        if mode == "required" and "request_ends_without_credential" in (evidence.get("conditions") or []) and \
                declarations and any(check.get("kind") == "credential_check" for check in checks):
            return False
        if open_ok and declarations and "credential_branch_skipped" in (evidence.get("conditions") or []):
            if mode == "anonymous" and not checks:
                return True
            if mode == "optional" and any(check.get("kind") == "credential_read" for check in checks):
                return True
        # Next.js: the handler and every helper it calls were read on a path no middleware covers, and nothing in
        # them reads or checks a credential (scan/node/engine/next_auth.py).
        if open_ok and mode == "anonymous" and not checks and not evidence.get("conditions"):
            return True
        return None
    data = code.get("access_declarations") or {}
    if data.get("schema_version") != "code-access-declarations-v1" or not data.get("items"):
        return None
    families, uncertain = {}, False
    for item in data["items"]:
        if not _location_ok(item.get("source")) or not _location_ok(item.get("declared_at")):
            uncertain = True
            continue
        scope, name, args = item.get("scope"), item.get("name", "").split(".")[-1], item.get("arguments")
        family, value = None, None
        if name in ("PermitAll", "DenyAll", "RolesAllowed"):
            family = "jsr250"
            value = True if name == "PermitAll" and args == [] else False if name == "DenyAll" and args == [] or name == "RolesAllowed" and args else None
        elif name == "Secured":
            family, value = "secured", False if args else None
        elif name == "PreAuthorize" and isinstance(args, list) and len(args) == 1:
            family = "preauthorize"
            expression = args[0].strip()
            value = True if expression == "permitAll()" else False if expression in (
                "isAuthenticated()", "isFullyAuthenticated()", "denyAll()") or re.fullmatch(
                    r"has(?:Any)?(?:Role|Authority)\('[^']+'(?:\s*,\s*'[^']+')*\)", expression) else None
        if value is None or scope not in {"handler_class", "handler_method", "route_class", "route_method", "callee_class", "callee_method"}:
            uncertain = True
            continue
        families.setdefault((family, scope), set()).add(value)
    decisions = []
    for family in {f for f, _ in families}:
        for owner in ("handler", "route", "callee"):
            # Supported same-family method declaration overrides its class declaration only.
            values = families.get((family, owner + "_method"), families.get((family, owner + "_class")))
            if values:
                decisions.extend(values)
    if uncertain or not decisions or len(set(decisions)) != 1:
        return None
    # A callee PermitAll cannot grant anonymous access to its caller.
    if decisions[0] and not any(v == {True} and scope.startswith(("handler", "route")) for (_, scope), v in families.items()):
        return None
    if decisions[0] and not open_ok:
        return None
    return decisions[0]


def spec_anonymous(ref):
    security = ref.operation.get("security", ref.upload.document.get("security"))
    if not isinstance(security, list):
        return None
    if not security or {} in security:
        return True
    schemes = ((ref.upload.document.get("components") or {}).get("securitySchemes") or {})
    if any(not isinstance(requirement, dict) or any(name not in schemes or not isinstance(schemes[name], dict)
            or schemes[name].get("type") not in {"http", "apiKey", "oauth2", "openIdConnect", "mutualTLS"}
            or not isinstance(scopes, list) or any(not isinstance(scope, str) for scope in scopes)
            for name, scopes in requirement.items()) for requirement in security):
        return None
    return False


def _request_file(document, request):
    """One explicit request file schema, using the existing finite local-ref traversal."""
    from sade_common.schema_walk import SchemaGraph
    request = request or {}
    roots = [(item.get("schema"), item.get("in")) for item in request.get("parameters") or []
             if item.get("in") in ("path", "query", "header", "cookie")]
    body = request.get("body") or {}
    if body.get("state") != "absent":
        roots.extend((item.get("schema"), "body") for item in body.get("content") or [])
    if not roots:
        return None
    graph = SchemaGraph(document)
    for schema, location in roots:
        try:
            for occurrence in graph.walk(schema, graph.pointer(schema)):
                node = occurrence.node
                if not isinstance(node, dict) or node.get("state") == "unresolved" or "x-sade-unknown" in node:
                    continue
                kind = node.get("type")
                string = kind == "string" or isinstance(kind, list) and "string" in kind
                overlay = next((at for fmt, at in occurrence.overlays if fmt == "binary"), None)
                if kind == "file" or string and (node.get("format") == "binary" or overlay is not None):
                    return (occurrence.at if kind == "file" or node.get("format") == "binary" else overlay), location
        except (KeyError, ValueError, TypeError, IndexError):
            continue  # Unresolved/unsupported references are not a positive or negative F.
    return None


def normalize_priority(entry, api, inputs, exposure, *, log_indices, api_edges, official_path=False,
                       rule_version=RULE_VERSION):
    """Normalize this canonical API's source facts; the returned evidence contains no raw values."""
    from sade_analysis_worker.log_analysis.priority_evidence import validate as validate_log, event, COVERAGE
    from sade_common.sensitive import builtin
    from sade_common.fields import flatten_fields, _openapi_fields

    if rule_version not in ("api-priority-v4", RULE_VERSION):
        raise ValueError("Unsupported priority rule version")
    ladder = rule_version == RULE_VERSION

    if inputs.settings_version is not None and (type(inputs.settings_version) is not int or inputs.settings_version < 1):
        raise ValueError("Invalid priority settings snapshot version")

    impact_of = type_impacts(inputs.data_impacts)
    window = (inputs.log_inventory or {}).get("sade.window") or {"from": None, "to": None}
    signals, context = dict.fromkeys(SIGNALS), dict.fromkeys(CONTEXT)
    evidence, reasons, input_refs, versions, missing = [], [], set(), set(), []
    contributions = {k: [] for k in (*SIGNALS, *CONTEXT)}
    o_rules = []
    sample_environments = {}

    def add(signal, value, source, kind, ref, pointer, code, *, related=(), **details):
        contributions[signal].append(value)
        identifier = f"ev-{len(evidence) + 1}"
        item = dict(id=identifier, signal=signal, value=value, source=source, kind=kind,
            input_ref=ref, pointer=pointer, api_key=entry.key, window=dict(window),
            point=None, request=None, type_id=None, location=None, code=code,
            credential_kind=None, value_present=None, context_confirmed=None)
        item.update(details)
        evidence.append(item)
        reasons.append(dict(code=code, signals=[signal], evidence_ids=[identifier, *related]))
        if ref:
            input_refs.add(ref)
        return identifier

    sources = {"code": "not_available", "spec": "not_available", "log": "not_available"}
    auth_code = []
    code_states = []
    for ref in entry.codes:
        inv = ref.inputs.code_inventory or {}
        scan = inv.get("scan") or {}
        ref_id = ref.inputs.code_input_ref or "code:" + str(scan.get("id") or "unknown")
        input_refs.add(ref_id)
        status = scan.get("status")
        quality = ref.inputs.code_analysis or {}
        code_states.append("failed" if status == "failed" or quality.get("status") == "failed" else
            "unsupported" if status == "unsupported" else "complete" if status in ("completed", "complete", "done", "success") and quality.get("status") == "completed" else "partial")
        sources["code"] = min(code_states, key=("failed", "unsupported", "partial", "complete").index)
        for key in ("rule_version", "engine_version"):
            if quality.get(key):
                versions.add(str(quality[key]))
        anonymous = code_anonymous(ref)
        code = ref.api.get("code") or {}
        auth_key = "auth_evidence" if code.get("auth_evidence") else "access_declarations"
        if auth_key == "auth_evidence":
            versions.add("nextjs-auth-evidence-v1" if code.get("framework") == "nextjs" else "fastify-auth-evidence-v1")
        elif code.get(auth_key):
            versions.add("code-access-declarations-v1")
        auth_code.append(anonymous)
        add("anonymous_allowed", anonymous, "code", "inference" if auth_key == "auth_evidence" else "declaration", ref_id,
            f"/apis/{ref.index}/code/{auth_key}" if auth_key in code else None,
            "CODE_AUTH_DECLARATION")
        if entry.method in ("PUT", "PATCH", "DELETE"):
            add("W", True, "code", "declaration", ref_id, f"/apis/{ref.index}/method", "DECLARED_MUTATION_METHOD")
        if file := _request_file(inv, (ref.api.get("fields") or {}).get("request")):
            add("F", True, "code", "declaration", ref_id, file[0], "REQUEST_FILE_DECLARATION", location=file[1])
    spec_auth = spec_anonymous(entry.spec) if entry.spec else None
    if entry.spec:
        ref_id = entry.spec.upload.input_ref or "spec:" + entry.spec.upload.service
        input_refs.add(ref_id)
        status = (entry.spec.upload.analysis or {}).get("status")
        sources["spec"] = "complete" if status == "completed" else "failed" if status == "failed" else "partial"
        add("anonymous_allowed", spec_auth, "spec", "declaration", ref_id,
            "/paths/" + entry.spec.path.replace("~", "~0").replace("/", "~1") + "/" + entry.method.lower(), "SPEC_EFFECTIVE_SECURITY")
        if entry.method in ("PUT", "PATCH", "DELETE"):
            add("W", True, "spec", "declaration", ref_id, "/paths", "DECLARED_MUTATION_METHOD")
        request = _openapi_fields(entry.spec.upload.document, entry.spec.path, entry.method)["request"]
        if file := _request_file(entry.spec.upload.document, request):
            add("F", True, "spec", "declaration", ref_id, file[0], "REQUEST_FILE_DECLARATION", location=file[1])
        for key in ("rule_version", "engine_version"):
            if (entry.spec.upload.analysis or {}).get(key):
                versions.add(str(entry.spec.upload.analysis[key]))
    known_code_auth = auth_code[0] if auth_code and None not in auth_code and len(set(auth_code)) == 1 else None
    if known_code_auth is not None and spec_auth is not None:
        different = known_code_auth != spec_auth
        add("H", different and (not ladder or known_code_auth), "mapping", "declaration", None, None,
            "AUTH_DECLARATIONS_COMPARED")
        reasons[-1]["evidence_ids"] += [e["id"] for e in evidence if e["signal"] == "anonymous_allowed" and e["value"] is not None]
    auth_values = auth_code + ([spec_auth] if entry.spec else [])
    # Conflicting/unsupported declarations are not an effective anonymous grant.
    context["anonymous_allowed"] = auth_values[0] if auth_values and None not in auth_values and len(set(auth_values)) == 1 else None

    # Negative classification must cover every relevant declared source of this API.
    classification_complete = []
    for ref in entry.codes:
        # Per API: its own fields were all read (comparable) and classified. Gaps elsewhere in the scan do not count.
        analysis = ref.inputs.code_analysis or {}
        classified = analysis.get("status") == "completed" or (
            analysis.get("status") == "partial" and f"/apis/{ref.index}" in (analysis.get("classified_apis") or ()))
        classification_complete.append(ref.inputs.code_sensitive is not None and classified
            and ((ref.inputs.code_inventory or {}).get("scan") or {}).get("status") not in ("failed", "unsupported")
            and flatten_fields(ref.inputs.code_inventory, api=ref.api).comparable)
    if entry.spec:
        classification_complete.append(entry.spec.upload.sensitive is not None and (entry.spec.upload.analysis or {}).get("status") == "completed"
            and flatten_fields(entry.spec.upload.document, path=entry.spec.path, method=entry.method).comparable)
    if classification_complete:
        for key in ("S", "U"):
            contributions[key].append(False if all(classification_complete) else None)

    types = builtin()["types"]
    supported_types = {t["id"] for t in types} | {"credential"}
    credential_types = {t["id"] for t in types if t["category"] == "credential"} | {"credential"}
    classified = []
    for ref in entry.codes:
        scan = (ref.inputs.code_inventory or {}).get("scan") or {}
        ref_id = ref.inputs.code_sensitive_input_ref or ("staging.sensitive_result:" + str(ref.inputs.code_analysis["result_id"]) if (ref.inputs.code_analysis or {}).get("result_id") else "code_sensitive:" + str(scan.get("id") or "unknown"))
        for index, item in enumerate(ref.inputs.code_sensitive or []):
            if (exposure.names.group(item.get("service") or "") == entry.group and (item.get("method") or "").upper() == entry.method
                    and item.get("path") in (ref.api["path"], ref.full_path)):
                classified.append(("code", ref_id, "/" + str(index), item))
    if entry.spec:
        ref_id = "staging.sensitive_result:" + str(entry.spec.upload.analysis["result_id"]) if (entry.spec.upload.analysis or {}).get("result_id") else "spec_sensitive:" + (entry.spec.upload.input_ref or entry.spec.upload.service)
        for index, item in enumerate(entry.spec.upload.sensitive or []):
            if (item.get("method") or "").upper() == entry.method and item.get("path") in (entry.spec.path, entry.spec.full_path):
                classified.append(("spec", ref_id, "/" + str(index), item))
    field_evidence = {}
    for source, ref_id, pointer, item in classified:
        labels = item.get("labels") or []
        if item.get("part") in ("path", "query") and any(label not in supported_types for label in labels):
            contributions["U"].append(None)
            missing.append("custom_type_credential_category_unavailable")
        for label in labels:
            field_evidence[ref_id, pointer, label] = add("S", True, source, "declaration", ref_id, pointer,
                "SENSITIVE_DECLARATION", type_id=label, location=item.get("part"))
            if item.get("direction") != "response" and item.get("part") in ("path", "query") and label in credential_types:
                add("U", True, source, "declaration", ref_id, pointer, "URL_CREDENTIAL_DECLARATION", type_id=label, location=item["part"])
    if classification_complete and all(classification_complete) and not any(item.get("labels") for _, _, _, item in classified):
        for ref in entry.codes:
            ref_id = ref.inputs.code_sensitive_input_ref or ("staging.sensitive_result:" + str(ref.inputs.code_analysis["result_id"]) if (ref.inputs.code_analysis or {}).get("result_id") else "code_sensitive:" + str((ref.inputs.code_inventory.get("scan") or {}).get("id") or "unknown"))
            add("S", False, "code", "declaration", ref_id, None, "COMPLETED_SENSITIVE_CLASSIFICATION_NEGATIVE")
        if entry.spec:
            ref_id = "staging.sensitive_result:" + str(entry.spec.upload.analysis["result_id"]) if (entry.spec.upload.analysis or {}).get("result_id") else "spec_sensitive:" + (entry.spec.upload.input_ref or entry.spec.upload.service)
            add("S", False, "spec", "declaration", ref_id, None, "COMPLETED_SENSITIVE_CLASSIFICATION_NEGATIVE")
    db_write, value_flow, dependency_count = static_relations(entry, api_edges, classified, field_evidence, add, missing,
        bounded_negative=ladder, impacts=impact_of)
    mismatch = api["sade.mismatch"]
    ambiguous = any(flag for _, flag in entry.priority_logs)
    official_scope = [upload for upload in inputs.spec_uploads if exposure.names.group(upload.service) == entry.group]
    observations = [item for row, _ in entry.priority_logs for item in row.get("sade.access_observations") or []]
    only_gateway = (not entry.code and not entry.spec and bool(observations) and
                    all(item.get("response_from") == "gateway" and item.get("outcome") != "reached"
                        for item in observations))
    management_allowed = not only_gateway and bool(official_scope) and not (ambiguous or entry.gateway_probe or
        api.get("sade.external_target") or len(entry.codes) > 1)
    registration_gap = None
    field_mismatch = None
    registration_question = None
    registration_proof = []
    if management_allowed:
        if entry.spec:
            registration_gap = False
        elif len(official_scope) == 1 and api["sade.status"] in ("not_in_spec", "shadow"):
            different_method = official_path and not entry.spec
            reached = [p for p in api.get("sade.access_scope_evidence") or [] if p.get("source") == "log"
                       and p.get("state") == "confirmed" and p.get("disposition") == "forward"
                       and p.get("response_from") != "gateway"]
            if not ladder or ((not different_method and entry.code) or reached):
                registration_gap = True
                if ladder and (different_method or not entry.code):
                    registration_proof = [add("D", True, "log", "observation", p["input_ref"], p["pointer"],
                                              "APP_REACHED_UNREGISTERED_API") for p in reached]
            elif different_method:
                registration_question = ladder_rules.METHOD_APP_REACH_UNCONFIRMED
                ref = official_scope[0]
                add("D", None, "spec", "declaration", ref.input_ref or "spec:" + ref.service, "/paths",
                    "OFFICIAL_PATH_METHOD_DIFFERENCE")
        field_mismatch = bool(mismatch) if entry.spec and mismatch is not None else None
    if registration_gap is not None:
        add("D", registration_gap, "mapping", "inference", None, "/sade.status", "OFFICIAL_REGISTRATION_COMPARISON",
            related=registration_proof)
    if field_mismatch is not None:
        add("D", field_mismatch, "mapping", "inference", None, "/sade.mismatch", "OFFICIAL_FIELD_COMPARISON")

    log_values = {k: [] for k in ("S", "U", "T", "O")}
    log_states = []
    partial_inspections = []
    o_counts = []
    for row, row_ambiguous in entry.priority_logs:
        ref_id = inputs.log_input_ref or "log:" + str((inputs.log_inventory or {}).get("sade.job_id") or "unknown")
        row_index = log_indices[id(row)]
        prefix = f"/sade.apis/{row_index}"
        input_refs.add(ref_id)
        if row_ambiguous:
            missing.append("ambiguous_log_api_identity")
            log_states.append("unknown")
            for values in log_values.values():
                values.append(None)
            continue
        summary = row.get("sade.priority_evidence")
        supported_logs = {EVIDENCE_VERSION, "priority-evidence-v2"} if ladder else {EVIDENCE_VERSION}
        unsupported = isinstance(summary, dict) and summary.get("schema_version") not in supported_logs
        if unsupported:
            missing.append("unsupported_log_priority_evidence_version")
            summary = None
        if summary is not None:
            validate_log(summary, window)
            versions.add(summary["schema_version"])
            new_log = summary["schema_version"] == "priority-evidence-v2"
            keys = {"schema_version", "event_count", "facts", "examples", "examples_truncated", "scope"}
            if new_log:
                keys.add("o_events")
                if "partial_sensitive_environments" in summary:
                    keys.add("partial_sensitive_environments")
                    partial_inspections.append((summary["partial_sensitive_environments"], ref_id,
                                                prefix + "/sade.priority_evidence/partial_sensitive_environments"))
            if (set(summary) != keys
                    or not isinstance(summary["examples"], list) or len(summary["examples"]) > 20
                    or type(summary["examples_truncated"]) is not bool
                    or set(summary["scope"]) != {"window", "input_refs", "observation_points"}
                    or any(not isinstance(summary["scope"][k], list) or any(not isinstance(v, str) for v in summary["scope"][k]) for k in ("input_refs", "observation_points"))):
                raise ValueError("Invalid priority aggregate provenance")
            for obs in summary["examples"]:
                if not isinstance(obs, dict) or set(obs) - {"environment"} != {"point_id", "point_kind", "direction", "scheme", "scheme_basis", "external", "sensitive", "event_id", "input_ref"}:
                    raise ValueError("Invalid priority example provenance")
                _facts, observations, _coverage = event(dict(schema_version=EVIDENCE_VERSION,
                    coverage=dict.fromkeys(COVERAGE, "unknown"), observations=[{k: v for k, v in obs.items() if k not in ("event_id", "input_ref", "environment")}]))
                if not observations or not isinstance(obs["event_id"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", obs["event_id"]) or obs["input_ref"] not in summary["scope"]["input_refs"]:
                    raise ValueError("Invalid priority example identity")
                if any(value is True and not summary["facts"][name]["true_count"] for name, value in _facts.items()):
                    raise ValueError("Priority representative contradicts whole-input counters")
            counters = summary["facts"]
            if new_log:
                http = counters["external_http"]
                observed = True if http["true_count"] else False if summary["event_count"] and not http["unknown_count"] else None
                add("T", observed, "log", "observation", ref_id, prefix + "/sade.priority_evidence/facts/external_http",
                    "LOG_EXTERNAL_HTTP")
                o_counts.append(summary["o_events"])
            if any(counters[child]["true_count"] > counters[parent]["true_count"] for child, parent in (
                    ("url_credential", "sensitive"), ("external_http_sensitive", "sensitive"),
                    ("external_http_sensitive", "observed_http"), ("confirmed_url_credential", "url_credential"))):
                raise ValueError("Contradictory qualified log evidence")
            log_states.append("complete" if summary["event_count"] and all(not fact["unknown_count"] for fact in summary["facts"].values()) else "partial")
            input_refs.update(summary["scope"]["input_refs"])
            mapping = {"sensitive": "S", "url_credential": "U", "observed_http": "T",
                "external_http_sensitive": "O", "confirmed_url_credential": "O"}
            for name, signal in mapping.items():
                counters = summary["facts"][name]
                value = True if counters["true_count"] else False if summary["event_count"] and not counters["unknown_count"] else None
                log_values[signal].append(value)
                add(signal, value, "log", "observation", ref_id,
                    prefix + "/sade.priority_evidence/facts/" + name, "LOG_" + name.upper())
                if signal == "O" and value:
                    o_rules.append("P1_EXTERNAL_HTTP_SENSITIVE" if name == "external_http_sensitive" else "P1_URL_LONG_CREDENTIAL")
            for example_index, obs in enumerate(summary.get("examples") or []):
                # Examples supplement the full counters; they never determine their total/coverage.
                for mark in obs["sensitive"]:
                    add("S", True, "log", "observation", ref_id, prefix + "/sade.priority_evidence/examples/" + str(example_index), "LOG_SENSITIVE_EXAMPLE",
                        point={k: obs[k] for k in ("direction", "scheme", "scheme_basis")} | {"id": obs["point_id"], "kind": obs["point_kind"]},
                        request=dict(event_id=obs["event_id"], trace_id=None, span_id=None, request_id=None),
                        **{k: mark[k] for k in ("type_id", "location", "credential_kind", "value_present", "context_confirmed")})
                    sample_environments[evidence[-1]["id"]] = obs.get("environment")
        else:
            log_states.append("unsupported" if unsupported else "unknown")
            for key in ("S", "U", "T", "O"):
                log_values[key].append(None)
            missing.append("legacy_log_priority_evidence")
            # Existing typed log labels are positive S evidence, never proof of O or a negative.
            for label in sorted(set(row.get("sade.sensitive_labels") or [])):
                add("S", True, "log", "observation", ref_id, prefix + "/sade.sensitive_labels",
                    "LOG_TYPED_SENSITIVE_LABEL", type_id=label)
    if log_states:
        sources["log"] = "complete" if all(state == "complete" for state in log_states) else "unsupported" if all(state == "unsupported" for state in log_states) else "partial" if any(state in ("complete", "partial") for state in log_states) else "unknown"
    for key, values in log_values.items():
        if values:
            contributions[key].append(tri_or(values))
    for key in SIGNALS:
        signals[key] = tri_or(contributions[key])
    for key in ("public_access", "W", "T", "F"):
        context[key] = tri_or(contributions[key])
    if signals["S"] is False:
        signals["U"] = False
    # Use only confirmed log or gateway evidence for external access. Spec
    # server addresses, base URLs, and the broader reachable verdict are not evidence here.
    scope = api.get("sade.access_scope")
    proofs = api.get("sade.access_scope_evidence", [])
    selected = [proof for proof in proofs if proof.get("selected") and proof["scope"] == scope
                and proof.get("environment") and proof.get("state") == "confirmed"]
    envs = {proof["environment"] for proof in selected}
    environment = next(iter(envs)) if len(envs) == 1 else None
    captures = [(ref.api.get("code") or {}).get("environments") or {} for ref in entry.codes]
    unclear_route = (len(entry.codes) > 1 or any(site.get("condition") for ref in entry.codes
                     for site in (ref.api.get("code") or {}).get("registration_chain") or []) or (environment and any(
                         capture and capture.get(environment) != "registered" for capture in captures)))
    urls = [url for ref in entry.codes for url in (ref.api.get("exposure") or {}).get("urls") or []]
    captures_for_env = [url for url in urls if environment and
                        (url.get("deployment") or {}).get("environment") == environment]
    if any(url.get("route_status") == "not_deployed" for url in captures_for_env):
        missing.append("deployment_registration_unconfirmed")
        if not any(row["source"] == "log" for row in selected) and not any(
                url.get("route_status") == "deployed" for url in captures_for_env):
            unclear_route = True
    if scope in ("public", "partner") and environment and not unclear_route:
        for proof in selected:
            source = proof["source"]
            kind = "observation" if source == "log" else "declaration"
            code = "VERIFIED_API_ACCESS_SCOPE"
            add("E", True, source, kind, proof["input_ref"], proof["pointer"], code)
            add("public_access", scope == "public", source, kind, proof["input_ref"], proof["pointer"], code)
        signals["E"] = True
        context["public_access"] = scope == "public"
    # one more basis beside the access scope: the code scan's multi-hop way in (edge gateway -> gateway -> service)
    elif ways_in := [ref for ref in entry.codes if code_way_in(ref.api)]:
        for ref in ways_in:
            ref_id = ref.inputs.code_input_ref or "code:" + str((ref.inputs.code_inventory or {}).get("scan", {}).get("id") or "unknown")
            add("E", True, "code", "declaration", ref_id, f"/apis/{ref.index}/exposure/urls", "CODE_MULTI_HOP_EXPOSURE")
        signals["E"] = True
    else:
        missing.append("external_access_unconfirmed")
    if signals["U"] is True or signals["O"] is True:
        signals["S"] = True
    # M is a legacy joint signal (public + anonymous + method/write). V4 records its
    # operands separately; a declared method is not a write finding.
    complete = all(signals[k] is not None for k in SIGNALS if k != "M")
    quality = dict(status="complete" if complete else "partial" if evidence else "unknown", code_spec_comparison=
        "comparable" if mismatch is not None else "not_comparable" if entry.code and entry.spec else "unknown",
        sources=sources, input_refs=sorted(input_refs), settings_version=str(inputs.settings_version) if inputs.settings_version is not None else None,
        log_window=dict(window), classifier_versions=sorted(versions))
    result = dict(signals=signals, context=context, quality=quality, evidence=evidence, reasons=reasons,
        missing_inputs=missing, reference=dict(calls=entry.usage.calls, first_found_at=None, last_called_at=entry.usage.last_seen))
    reach = scope if signals["E"] is True else "unknown"
    response_basis = set()
    for source, ref_id, pointer, item in classified:
        if item.get("direction") == "response" and item.get("labels"):
            response_basis.add("declared")
            for label in item["labels"]:
                add("S", True, source, "declaration", ref_id, pointer, "SENSITIVE_RESPONSE_DECLARATION",
                    type_id=label, location=item.get("part"))
    def same_environment(item):
        # The same API may aggregate events from many environments. Only the selected
        # sample's own environment permits a join, even when every access sample says prod.
        return item["source"] != "log" or (environment is not None
                and sample_environments.get(item["id"]) == environment)

    observed_responses = [e for e in evidence if e["code"] == "LOG_SENSITIVE_EXAMPLE"
                          and e["point"]["direction"] == "response" and e["value_present"] is True]
    if any(same_environment(e) for e in observed_responses):
        response_basis.add("observed")
    elif observed_responses:
        missing.append("response_environment_unconfirmed")
    typed = [e for e in evidence if e["signal"] == "S" and e["value"] and e["type_id"]]
    if reach != "unknown":
        # The matrix rates impact in this reachability environment. Keep out-of-environment
        # evidence in the ledger without discarding independently proven in-scope types.
        scoped = [e for e in typed if same_environment(e)]
        if len(scoped) < len(typed):
            missing.append("environment_or_route_ambiguous")
        typed = scoped
    labels = {e["type_id"] for e in typed}
    impacts = {impact_of.get(label, "unknown") for label in labels}
    coverage_ok = bool(classification_complete) and all(classification_complete) and len(entry.codes) <= 1
    for environments, ref_id, pointer in partial_inspections:
        if environment is None or environment in environments or None in environments:
            coverage_ok = False
            add("S", None, "log", "observation", ref_id, pointer, "LOG_PARTIAL_SENSITIVE_INSPECTION")
    scoped_credential = any(e["signal"] == "U" and e["value"] is True
                            and (reach == "unknown" or same_environment(e)) for e in evidence)
    if value_flow or "high" in impacts or scoped_credential:
        impact = "high"
    elif "medium" in impacts:
        impact = "medium"
    # A type rated low on the Data Types screen is still detected, but counts like a completed negative
    # classification: with full coverage and nothing rated higher, the API is low impact.
    elif coverage_ok and (signals["S"] is False or impacts == {"low"} or ladder and signals["S"] is None and
                          any(e["code"] == "COMPLETED_SENSITIVE_CLASSIFICATION_NEGATIVE" for e in evidence)):
        impact = "low"
    else:
        impact = "unknown"
    if not coverage_ok:
        missing.append("sensitive_field_coverage")
    if impact == "medium" and (not coverage_ok or "unknown" in impacts or signals["S"] is None or
            any(state != "complete" for state in log_states) or (db_write and not value_flow and
            any(((ref.api.get("code") or {}).get("privacy_taint") or {}).get("status") != "complete" for ref in entry.codes))):
        missing.append("higher_impact_possible")
    if "unknown" in impacts or (signals["S"] is True and not labels and not signals["U"]):
        missing.append("sensitive_type_policy_unknown")
    if unclear_route or ambiguous or len({r["environment"] for r in proofs if r.get("state") == "confirmed"}) > 1:
        missing.append("environment_or_route_ambiguous")
    if only_gateway or entry.gateway_probe or any(p.get("response_from") == "gateway" for p in proofs):
        missing.append("gateway_direct_response")
    if known_code_auth is None:
        missing.append("code_authentication")
    if db_write is None:
        missing.append("db_write_unconfirmed")
    if registration_gap is None:
        missing.append("official_spec_registration")
    if field_mismatch is None:
        missing.append("field_comparison")
    if signals["O"] is None:
        missing.append("delivery_observation")
    conflict = None
    if known_code_auth is not None and spec_auth is not None and known_code_auth != spec_auth and not unclear_route:
        conflict = "code_weaker" if known_code_auth else "code_stricter"
    if ladder:
        if unclear_route:
            signals["H"] = None
        if conflict == "code_stricter":
            compared = next(r["evidence_ids"] for r in reasons if r["code"] == "AUTH_DECLARATIONS_COMPARED")
            add("D", True, "mapping", "inference", None, None, "STRICTER_CODE_AUTH_ALIGNMENT", related=compared)
            signals["D"] = True
    sort_calls, sort_last = (comparable_sort_usage(window, entry.usage.calls, entry.usage.last_seen)
                             if entry.has_log and not ambiguous else (None, None))
    # Keep auxiliary clues with their own evidence IDs. They never enter the matrix or floors.
    def clue(code, pointer):
        add("E", None, "mapping", "inference", None, pointer, code)

    if api.get("sade.gateway_bypass") is True:
        clue("GATEWAY_BYPASS_HINT", "/sade.gateway_bypass")
    for idx, url in enumerate(api.get("sade.base_urls") or []):
        if url.get("from") in ("spec", "code_route") and str(url.get("url")).startswith("http://"):
            clue("HTTP_DECLARATION_HINT", f"/sade.base_urls/{idx}")
    for idx, field in enumerate(api.get("sade.fields") or []):
        if (field.get("direction") == "request" and field.get("part") == "path"
                and field.get("type") == "int"):
            clue("NUMERIC_PARAMETER_HINT", f"/sade.fields/{idx}")
    for ref in entry.codes:
        for i, param in enumerate(((ref.api.get("fields") or {}).get("request") or {}).get("parameters") or []):
            if param.get("in") == "path" and (param.get("schema") or {}).get("format") == "uuid":
                add("E", None, "code", "declaration", ref.inputs.code_input_ref or "code:" +
                    str(((ref.inputs.code_inventory or {}).get("scan") or {}).get("id") or "unknown"),
                    f"/apis/{ref.index}/fields/request/parameters/{i}", "UUID_PARAMETER_HINT")
    if entry.spec:
        for source, params in (("", entry.spec.upload.document["paths"][entry.spec.path].get("parameters")),
                               ("/" + entry.method.lower(), entry.spec.operation.get("parameters"))):
            for i, param in enumerate(params or []):
                if param.get("in") == "path" and (param.get("schema") or {}).get("format") == "uuid":
                    pointer = "/paths/" + entry.spec.path.replace("~", "~0").replace("/", "~1") + source
                    add("E", None, "spec", "declaration", entry.spec.upload.input_ref or "spec:" + entry.spec.upload.service,
                        f"{pointer}/parameters/{i}", "UUID_PARAMETER_HINT")
    result["missing_inputs"] = sorted(set(missing))
    quality["input_refs"] = sorted(input_refs)
    deployed = [url["deployment"] for url in urls if url.get("route_status") == "deployed" and url.get("deployment")]
    deployed.extend(cap for ref in entry.codes for cap in
                    ((ref.api.get("code") or {}).get("library") or {}).get("captures") or [])
    deployment_envs = {cap["environment"] for cap in deployed if cap.get("environment")}
    display_env = environment or (next(iter(deployment_envs)) if len(deployment_envs) == 1 else None)
    deployments = {cap["deployment_version"] for cap in deployed if display_env and
                   cap.get("environment") == display_env and cap.get("deployment_version")}
    result["assessment"] = dict(impact=impact, reachability=reach, matrix_rank=None, applied_rules=[],
        unknowns=result["missing_inputs"], evidence=[e["id"] for e in evidence],
        auth_conflict_direction=conflict, code_anonymous=known_code_auth, spec_anonymous=spec_auth,
        sensitive_response=sorted(response_basis),
        management=dict(registration_gap=registration_gap, field_mismatch=field_mismatch),
        environment=display_env, deployment_version=next(iter(deployments)) if len(deployments) == 1 else None,
        sort=dict(db_write=db_write, calls=sort_calls, dependency_count=dependency_count, last_called_at=sort_last))
    if ladder:
        a = result["assessment"]
        data_level = ("high" if "high" in impacts or scoped_credential else "medium" if "medium" in impacts
                      else "none" if impact == "low" else "unknown")
        a.update(data_level=data_level, sensitive_write=value_flow or None)
        data_ids = [e["id"] for e in typed if impact_of.get(e["type_id"]) == impact]
        if value_flow:
            data_ids.extend(i for r in reasons if r["code"] == "VERIFIED_SENSITIVE_DB_VALUE_FLOW" for i in r["evidence_ids"])
        if scoped_credential:
            data_ids.extend(e["id"] for e in evidence if e["signal"] == "U" and e["value"] is True and
                            (reach == "unknown" or same_environment(e)))
        if impact == "low":
            data_ids.extend(e["id"] for e in evidence if e["code"] == "COMPLETED_SENSITIVE_CLASSIFICATION_NEGATIVE")
        if data_ids:
            reasons.append(dict(code="LADDER_DATA_BASIS", signals=["S"], evidence_ids=list(dict.fromkeys(data_ids))))
        response_ids = [e["id"] for e in evidence if e["code"] == "SENSITIVE_RESPONSE_DECLARATION"]
        response_ids.extend(e["id"] for e in observed_responses if same_environment(e))
        if response_ids:
            reasons.append(dict(code="LADDER_RESPONSE_BASIS", signals=["S"], evidence_ids=response_ids))
        # Each log slice is already deduplicated by event ID. Multiple slices can describe the
        # same request (gateway and upstream); their totals cannot safely be added here.
        comparable = len(entry.priority_logs) == len(o_counts) == 1 and not ambiguous
        summary = o_counts[0] if comparable and signals["O"] is True else {}
        count, recent = comparable_sort_usage(window, summary.get("count"), summary.get("last_seen_at"))
        a["sort"].update(o_event_count=count, o_last_seen_at=recent, evidence_basis=None)
        checks = []
        def check(code, status, reason):
            checks.append(dict(code=code, status=status, reason=reason))

        check("data", "confirmed" if data_level != "unknown" else "unknown",
              {"high":"high_sensitive_type", "medium":"medium_sensitive_type", "none":"inspected_no_sensitive",
               "unknown":"sensitive_field_coverage"}[data_level])
        check("write", "confirmed" if db_write is not None else "unknown",
              "linked_db_write" if db_write else "no_write_in_analyzed_scope" if db_write is False else "db_write_unconfirmed")
        check("reachability", "confirmed" if reach != "unknown" else "unknown",
              "verified_external_access" if reach != "unknown" else "external_access_unconfirmed")
        check("authentication", "confirmed" if known_code_auth is not None else "unknown",
              "code_auth_declared" if known_code_auth is not None else "code_authentication")
        check("management_registration", "confirmed" if registration_gap is not None else
              "unknown" if official_scope else "not_applicable",
              "official_registration_compared" if registration_gap is not None else
              registration_question or (ladder_rules.AMBIGUOUS_OFFICIAL_SCOPE if official_scope else "no_official_spec_in_run"))
        pair = bool(entry.code and entry.spec and management_allowed and not unclear_route)
        check("management_fields", "confirmed" if field_mismatch is not None else "unknown",
              "official_fields_compared" if field_mismatch is not None else ladder_rules.PAIRED_FIELDS_UNRESOLVED if pair else "field_comparison")
        declarations_compared = known_code_auth is not None and spec_auth is not None and not unclear_route
        check("authentication_comparison", "confirmed" if declarations_compared else "unknown" if official_scope else "not_applicable",
              "auth_declarations_compared" if declarations_compared else
              ladder_rules.ONE_SIDED_AUTH_COMPARISON if pair and ((spec_auth is None) != (known_code_auth is None)) else
              ladder_rules.PAIRED_AUTH_UNRESOLVED if pair else
              "no_official_spec_in_run" if not official_scope else "auth_comparison_unavailable")
        check("delivery", "confirmed" if signals["O"] is not None else "unknown",
              "observed_delivery_evaluated" if signals["O"] is not None else "operational_evidence_unavailable")
        http_values = [e["value"] for e in evidence if e["code"] == "LOG_EXTERNAL_HTTP"]
        http_status = tri_or(http_values)
        check("external_http", "confirmed" if http_status is not None else "unknown",
              "external_http_evaluated" if http_status is not None else "external_http_observation_unavailable")
        check("business_impact", "not_applicable", "outside_policy_scope")
        check("object_authorization", "not_applicable", "outside_policy_scope")
        a["checks"] = checks
        return evaluate_priority_v5(result)
    result = evaluate_priority_v4(result, o_rules=sorted(set(o_rules)))
    from .priority_v4 import link_decision_reasons
    link_decision_reasons(result, typed, [e for e in observed_responses if same_environment(e)], impact_of)
    return result
