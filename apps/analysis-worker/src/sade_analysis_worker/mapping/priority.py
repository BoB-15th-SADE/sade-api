"""Run-pinned API management priority. Declarations are not runtime enforcement.

The evaluator consumes tri-state facts only; normalization below retains the
canonical mapper's source references and never correlates independent events.
"""
from copy import deepcopy
from functools import lru_cache
from itertools import product
import ipaddress
from pathlib import PurePosixPath
import re

RULE_VERSION = "api-priority-v1"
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
        provisional=provisional, rule_version=RULE_VERSION, evidence_version=EVIDENCE_VERSION)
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


def code_anonymous(ref):
    """Interpret supported local declaration families; other scopes never cancel protection."""
    inventory = ref.inputs.code_inventory or {}
    if (inventory.get("scan") or {}).get("status") not in ("completed", "complete", "done", "success"):
        return None
    data = (ref.api.get("code") or {}).get("access_declarations") or {}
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


def normalize_priority(entry, api, inputs, exposure, *, log_indices):
    """Normalize this canonical API's source facts; the returned evidence contains no raw values."""
    from sade_analysis_worker.log_analysis.priority_evidence import validate as validate_log, event, COVERAGE
    from sade_common.sensitive import builtin
    from sade_common.fields import flatten_fields, _openapi_fields

    if inputs.settings_version is not None and (type(inputs.settings_version) is not int or inputs.settings_version < 1):
        raise ValueError("Invalid priority settings snapshot version")

    window = (inputs.log_inventory or {}).get("sade.window") or {"from": None, "to": None}
    signals, context = dict.fromkeys(SIGNALS), dict.fromkeys(CONTEXT)
    evidence, reasons, input_refs, versions, missing = [], [], set(), set(), []
    contributions = {k: [] for k in (*SIGNALS, *CONTEXT)}
    o_rules = []

    def add(signal, value, source, kind, ref, pointer, code, **details):
        contributions[signal].append(value)
        identifier = f"ev-{len(evidence) + 1}"
        item = dict(id=identifier, signal=signal, value=value, source=source, kind=kind,
            input_ref=ref, pointer=pointer, api_key=entry.key, window=dict(window),
            point=None, request=None, type_id=None, location=None, code=code,
            credential_kind=None, value_present=None, context_confirmed=None)
        item.update(details)
        evidence.append(item)
        reasons.append(dict(code=code, signals=[signal], evidence_ids=[identifier]))
        if ref:
            input_refs.add(ref)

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
        if (ref.api.get("code") or {}).get("access_declarations"):
            versions.add("code-access-declarations-v1")
        auth_code.append(anonymous)
        add("anonymous_allowed", anonymous, "code", "declaration", ref_id,
            f"/apis/{ref.index}/code/access_declarations" if "access_declarations" in (ref.api.get("code") or {}) else None,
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
        add("H", known_code_auth != spec_auth, "mapping", "declaration", None, None, "AUTH_DECLARATIONS_COMPARED")
        reasons[-1]["evidence_ids"] += [e["id"] for e in evidence if e["signal"] == "anonymous_allowed" and e["value"] is not None]
    auth_values = auth_code + ([spec_auth] if entry.spec else [])
    # Conflicting/unsupported declarations are not an effective anonymous grant.
    context["anonymous_allowed"] = auth_values[0] if auth_values and None not in auth_values and len(set(auth_values)) == 1 else None

    # Negative classification must cover every relevant declared source of this API.
    classification_complete = []
    for ref in entry.codes:
        classification_complete.append((ref.inputs.code_analysis or {}).get("status") == "completed"
            and sources["code"] == "complete" and flatten_fields(ref.inputs.code_inventory, api=ref.api).comparable)
    if entry.spec:
        classification_complete.append((entry.spec.upload.analysis or {}).get("status") == "completed"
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
    for source, ref_id, pointer, item in classified:
        labels = item.get("labels") or []
        if item.get("part") in ("path", "query") and any(label not in supported_types for label in labels):
            contributions["U"].append(None)
            missing.append("custom_type_credential_category_unavailable")
        for label in labels:
            add("S", True, source, "declaration", ref_id, pointer, "SENSITIVE_DECLARATION", type_id=label, location=item.get("part"))
            if item.get("part") in ("path", "query") and label in credential_types:
                add("U", True, source, "declaration", ref_id, pointer, "URL_CREDENTIAL_DECLARATION", type_id=label, location=item["part"])
    if classification_complete and all(classification_complete) and not any(item.get("labels") for _, _, _, item in classified):
        for ref in entry.codes:
            ref_id = ref.inputs.code_sensitive_input_ref or ("staging.sensitive_result:" + str(ref.inputs.code_analysis["result_id"]) if (ref.inputs.code_analysis or {}).get("result_id") else "code_sensitive:" + str((ref.inputs.code_inventory.get("scan") or {}).get("id") or "unknown"))
            add("S", False, "code", "declaration", ref_id, None, "COMPLETED_SENSITIVE_CLASSIFICATION_NEGATIVE")
        if entry.spec:
            ref_id = "staging.sensitive_result:" + str(entry.spec.upload.analysis["result_id"]) if (entry.spec.upload.analysis or {}).get("result_id") else "spec_sensitive:" + (entry.spec.upload.input_ref or entry.spec.upload.service)
            add("S", False, "spec", "declaration", ref_id, None, "COMPLETED_SENSITIVE_CLASSIFICATION_NEGATIVE")
    for ref in entry.codes:
        flow = ref.inputs.code_flow or {}
        for index, edge in enumerate(flow.get("edges") or []):
            owner = (flow.get("nodes") or {}).get(edge.get("from")) or {}
            linked = edge.get("entry_api") or {}
            if (edge.get("kind") == "database_access" and (edge.get("database") or {}).get("operation") in ("write", "read_write")
                    and exposure.names.group(owner.get("name") or "") == entry.group
                    and linked.get("method") == ref.api["method"] and linked.get("path") == ref.api["path"]):
                add("W", True, "code", "declaration", ref.inputs.code_flow_input_ref or "code_flow:" + str((flow.get("scan") or {}).get("id") or "unknown"),
                    f"/edges/{index}", "API_LINKED_DB_MUTATION")
    mismatch = api["sade.mismatch"]
    if mismatch is not None or api["sade.status"] in ("shadow", "not_in_spec"):
        add("D", bool(mismatch) or api["sade.status"] in ("shadow", "not_in_spec"), "mapping", "inference", None,
            "/sade.mismatch", "MAINTENANCE_COMPARISON")

    log_values = {k: [] for k in ("S", "U", "T", "O", "E", "public_access")}
    log_states = []
    for row, ambiguous in entry.priority_logs:
        ref_id = inputs.log_input_ref or "log:" + str((inputs.log_inventory or {}).get("sade.job_id") or "unknown")
        row_index = log_indices[id(row)]
        prefix = f"/sade.apis/{row_index}"
        input_refs.add(ref_id)
        if ambiguous:
            missing.append("ambiguous_log_api_identity")
            log_states.append("unknown")
            for values in log_values.values():
                values.append(None)
            continue
        summary = row.get("sade.priority_evidence")
        unsupported = isinstance(summary, dict) and summary.get("schema_version") != EVIDENCE_VERSION
        if unsupported:
            missing.append("unsupported_log_priority_evidence_version")
            summary = None
        if summary is not None:
            validate_log(summary, window)
            versions.add(EVIDENCE_VERSION)
            if (set(summary) != {"schema_version", "event_count", "facts", "examples", "examples_truncated", "scope"}
                    or not isinstance(summary["examples"], list) or len(summary["examples"]) > 20
                    or type(summary["examples_truncated"]) is not bool
                    or set(summary["scope"]) != {"window", "input_refs", "observation_points"}
                    or any(not isinstance(summary["scope"][k], list) or any(not isinstance(v, str) for v in summary["scope"][k]) for k in ("input_refs", "observation_points"))):
                raise ValueError("Invalid priority aggregate provenance")
            for obs in summary["examples"]:
                if not isinstance(obs, dict) or set(obs) != {"point_id", "point_kind", "direction", "scheme", "scheme_basis", "external", "sensitive", "event_id", "input_ref"}:
                    raise ValueError("Invalid priority example provenance")
                _facts, observations, _coverage = event(dict(schema_version=EVIDENCE_VERSION,
                    coverage=dict.fromkeys(COVERAGE, "unknown"), observations=[{k: v for k, v in obs.items() if k not in ("event_id", "input_ref")}]))
                if not observations or not isinstance(obs["event_id"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", obs["event_id"]) or obs["input_ref"] not in summary["scope"]["input_refs"]:
                    raise ValueError("Invalid priority example identity")
                if any(value is True and not summary["facts"][name]["true_count"] for name, value in _facts.items()):
                    raise ValueError("Priority representative contradicts whole-input counters")
            counters = summary["facts"]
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
        else:
            log_states.append("unsupported" if unsupported else "unknown")
            for key in ("S", "U", "T", "O"):
                log_values[key].append(None)
            missing.append("legacy_log_priority_evidence")
            # Existing typed log labels are positive S evidence, never proof of O or a negative.
            if row.get("sade.sensitive_labels"):
                add("S", True, "log", "observation", ref_id, prefix + "/sade.sensitive_labels", "LOG_TYPED_SENSITIVE_LABEL")
        ips = row.get("sade.client_ips") or {}
        all_ips = ips.get("all_ips")
        if inputs.settings_version is not None and (all_ips is not None or ips.get("ips")):
            for cidr in list(inputs.settings.get("internal_networks") or []) + [item["cidr"] for item in inputs.settings.get("partner_ips") or []]:
                ipaddress.ip_network(cidr, strict=False)
        if all_ips is not None and inputs.settings_version is not None:
            if not isinstance(all_ips, list) or any(not isinstance(ip, str) or "%" in ip or str(ipaddress.ip_address(ip)) != ip for ip in all_ips):
                raise ValueError("Invalid full priority client IP provenance")
            if type(ips.get("all_ips_complete")) is not bool or type(ips.get("unattributed_count")) is not int or ips["unattributed_count"] < 0:
                raise ValueError("Invalid full priority client IP coverage")
            scopes = [exposure.classify([ip]) for ip in all_ips]
            complete = ips["all_ips_complete"] and ips["unattributed_count"] == 0 and bool(all_ips) and summary is not None and summary["event_count"] > 0
            for key, positive in (("E", any(s in ("public", "partner") for s in scopes)),
                                  ("public_access", "public" in scopes)):
                value = True if positive else False if complete else None
                log_values[key].append(value)
                add(key, value, "log", "observation", ref_id, prefix + "/sade.client_ips/all_ips", "FULL_API_CLIENT_IP_SCOPE")
        else:
            # A per-API preview may prove a positive; it can never exclude unseen external/Public access.
            preview_scope = []
            if inputs.settings_version is not None:
                for value in ips.get("ips") or []:
                    try:
                        address = ipaddress.ip_address(value)
                        if getattr(address, "scope_id", None) is None:
                            preview_scope.append(exposure.classify([str(address)]))
                    except (ValueError, TypeError):
                        continue
            for key, positive in (("E", any(scope in ("public", "partner") for scope in preview_scope)),
                                  ("public_access", "public" in preview_scope)):
                value = True if positive else None
                log_values[key].append(value)
                if positive:
                    add(key, True, "log", "observation", ref_id, prefix + "/sade.client_ips/ips", "API_IP_PREVIEW_POSITIVE_ONLY")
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
    # A supported configuration path is positive reachability, never a negative from missing routes.
    if api.get("sade.reachable") is True and set(api.get("sade.exposure_from") or []) & {"code_route", "settings_gateway", "spec_servers"}:
        add("E", True, "mapping", "declaration", None, "/sade.exposure_from", "CONFIGURED_EXTERNAL_ROUTE")
        signals["E"] = True
    elif signals["E"] is False and api.get("sade.reachable") is not False:
        signals["E"] = None  # Internal observations do not exclude an unassessed configured outside path.
        missing.append("external_configuration_not_ruled_out")
    elif signals["E"] is False:
        add("E", False, "mapping", "declaration", None, "/sade.reachable", "EXTERNAL_PATHS_EVALUATED_NEGATIVE")
    if signals["U"] is True or signals["O"] is True:
        signals["S"] = True
    signals["M"] = tri_and(context["public_access"], context["anonymous_allowed"], context["W"])
    if signals["M"] is True:
        add("M", True, "mapping", "declaration", None, None, "PUBLIC_ANONYMOUS_MUTATION_CONJUNCTION")
        reasons[-1]["evidence_ids"] += [e["id"] for e in evidence if e["value"] is True and e["signal"] in ("public_access", "anonymous_allowed", "W")]
    if context["public_access"] is True:
        signals["E"] = True
    # Absent code/spec/log coverage is not a global negative. Only the pure evaluator can accept P4
    # when a future source normalizer supplies actual complete assessment evidence.
    relevant_negative_complete = all(signals[k] is False for k in ("S", "E", "H", "D")) and _possible_rank(
        tuple(signals.get(k, context.get(k)) for k in DECISION_KEYS)) == 4
    complete = relevant_negative_complete or all(signals[k] is not None for k in SIGNALS)
    quality = dict(status="complete" if complete else "partial" if evidence else "unknown", code_spec_comparison=
        "comparable" if mismatch is not None else "not_comparable" if entry.code and entry.spec else "unknown",
        sources=sources, input_refs=sorted(input_refs), settings_version=str(inputs.settings_version) if inputs.settings_version is not None else None,
        log_window=dict(window), classifier_versions=sorted(versions))
    result = dict(signals=signals, context=context, quality=quality, evidence=evidence, reasons=reasons,
        missing_inputs=missing, reference=dict(calls=entry.usage.calls, first_found_at=None, last_called_at=entry.usage.last_seen))
    return evaluate_priority(result, o_rules=sorted(set(o_rules)))
