"""Value-free event qualification and whole-input counters, not priority grades or trace correlation."""
import json
import ipaddress
import re
from datetime import datetime, timezone

from sade_common import sensitive as sensitive_types

VERSION = "priority-evidence-v1"
SUMMARY_VERSION = "priority-evidence-v2"
FACTS = ("sensitive", "url_credential", "observed_http", "external_http_sensitive", "confirmed_url_credential")
SUMMARY_FACTS = (*FACTS, "external_http")
COVERAGE = ("request_body", "response_body", "path", "query")
SENSITIVE_INPUTS = {"request": ("request_body", "path", "query"), "response": ("response_body",)}
STATES = {"complete", "partial", "not_available", "unsupported", "unknown"}
TYPE_CATEGORIES = {item["id"]: item["category"] for item in sensitive_types.builtin()["types"]}


def _and(*values):
    return False if False in values else None if None in values else True


def _or(values):
    values = list(values)
    return True if True in values else None if None in values or not values else False


def _transport(obs):
    observed = obs["scheme_basis"] in ("observed", "trusted_forwarded") and obs["direction"] != "unknown"
    http = (obs["scheme"] == "http") if observed and obs["scheme"] != "unknown" else None
    external = False if obs["point_kind"] == "service_http" or obs["external"] is False else (
        True if obs["point_id"] and obs["point_kind"] == "external_http" and obs["external"] is True else None)
    return http, external


def _utc(value):
    # ClickHouse returns an unqualified UTC timestamp; structured windows may carry offsets.
    parsed = datetime.fromisoformat(value)
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def event(raw):
    """Malformed/legacy/unsupported metadata is unknown. Never return arbitrary input fields or values."""
    try:
        obj = json.loads(raw) if isinstance(raw, str) else raw
        if not isinstance(obj, dict) or obj.get("schema_version") != VERSION:
            raise ValueError
        if set(obj) != {"schema_version", "coverage", "observations"}:
            raise ValueError
        coverage, observations = obj["coverage"], obj["observations"]
        if not isinstance(coverage, dict) or set(coverage) != set(COVERAGE):
            raise ValueError
        if any(not isinstance(v, str) or v not in STATES for v in coverage.values()):
            raise ValueError
        if not isinstance(observations, list) or not observations:
            raise ValueError
        clean = []
        for obs in observations:
            if not isinstance(obs, dict) or set(obs) != {"point_id", "point_kind", "direction", "scheme", "scheme_basis", "external", "sensitive"}:
                raise ValueError
            if obs["point_id"] is not None and (not isinstance(obs["point_id"], str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", obs["point_id"])):
                raise ValueError
            for key, allowed in (("point_kind", {"external_http", "service_http", "unknown"}),
                                 ("direction", {"request", "response", "unknown"}),
                                 ("scheme", {"http", "https", "unknown"}),
                                 ("scheme_basis", {"observed", "trusted_forwarded", "declared", "unknown"})):
                if not isinstance(obs[key], str) or obs[key] not in allowed:
                    raise ValueError
            if obs["external"] is not None and type(obs["external"]) is not bool:
                raise ValueError
            if (obs["point_kind"] == "service_http" and obs["external"] is True) or (obs["point_kind"] == "external_http" and obs["external"] is False):
                raise ValueError
            if not isinstance(obs["sensitive"], list):
                raise ValueError
            for mark in obs["sensitive"]:
                if not isinstance(mark, dict) or set(mark) != {"type_id", "location", "detection", "value_present", "credential_kind", "context_confirmed"}:
                    raise ValueError
                if not isinstance(mark["type_id"], str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", mark["type_id"]):
                    raise ValueError
                for key, allowed in (("location", {"path", "query", "header", "cookie", "body"}),
                                     ("detection", {"name", "value", "format", "context"}),
                                     ("credential_kind", {"password", "long_lived", "short_lived", "unknown", "not_credential"})):
                    if not isinstance(mark[key], str) or mark[key] not in allowed:
                        raise ValueError
                if any(mark[k] is not None and type(mark[k]) is not bool for k in ("value_present", "context_confirmed")):
                    raise ValueError
            clean.append(obs)
    except (ValueError, TypeError, KeyError, RecursionError):
        return dict.fromkeys(FACTS), [], dict.fromkeys(COVERAGE, "unknown")

    complete = all(v == "complete" for v in coverage.values())
    url_complete = coverage["path"] == coverage["query"] == "complete"
    sensitive, url_credentials, http, joint, confirmed = [], [], [], [], []
    for obs in clean:
        marks = obs["sensitive"]
        relevant = SENSITIVE_INPUTS.get(obs["direction"], SENSITIVE_INPUTS["request"])
        has_sensitive = True if marks else False if all(coverage[k] == "complete" for k in relevant) else None
        sensitive.append(has_sensitive)
        transport, external = _transport(obs)
        http.append(transport)
        # A typed field declaration alone is not proof a nonempty sensitive value crossed this leg.
        delivered = _or(_and(m["value_present"], True if m["detection"] != "name" or m["context_confirmed"] is True else None) for m in marks) if marks else has_sensitive
        joint.append(_and(delivered, transport, external))
        for mark in marks:
            if mark["location"] in ("path", "query") and obs["direction"] == "request":
                # Subtype is not authority for the type's category. Custom categories are not in this wire input;
                # do not fetch today's settings or infer one from a type name to classify historical evidence.
                category = TYPE_CATEGORIES.get(mark["type_id"])
                credential = None if category is None else category == "credential"
                url_credentials.append(credential)
                kind = None
                if credential is True:
                    if mark["credential_kind"] == "password" and mark["type_id"] == "password":
                        kind = True
                    elif mark["credential_kind"] == "long_lived":
                        kind = True
                    elif mark["credential_kind"] == "short_lived":
                        kind = False
                confirmed.append(_and(credential, kind, mark["value_present"], mark["context_confirmed"]))
    url_credential = _or(url_credentials) if url_credentials else False
    facts = {
        "sensitive": True if any(s is True for s in sensitive) else False if complete else None,
        "url_credential": True if url_credential is True else False if url_complete and url_credential is False else None,
        "observed_http": _or(http),
        "external_http_sensitive": _or(joint),
        "confirmed_url_credential": _or(confirmed) if confirmed else False if url_complete else None,
    }
    return facts, clean, coverage


ENVIRONMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~-]{0,199}")


def attach(inventory, rows, prefixes, rules, ips):
    """Consume every FINAL event once for its API; representative examples never limit counters."""
    from sade_analysis_worker.log_analysis import aggregate

    apis = {a["sade.api_key"]: a for a in inventory["sade.apis"]}
    window = inventory["sade.window"]
    start, end = _utc(window["from"]), _utc(window["to"])
    if start > end:
        raise ValueError("Invalid priority evidence window")
    summaries, seen, missing_ips = {}, {}, {}
    for raw_row in rows:
        row = aggregate._strip_prefix(raw_row, prefixes)
        key = aggregate.api_key(row["service"], row["method"], aggregate.api_template(row["service"], row["method"], row["path"], rules))
        if key not in apis:
            continue
        summary = summaries.setdefault(key, {"schema_version": SUMMARY_VERSION, "event_count": 0,
            "facts": {name: {"true_count": 0, "false_count": 0, "unknown_count": 0} for name in SUMMARY_FACTS},
            "o_events": {"count": 0, "last_seen_at": None},
            "examples": [], "examples_truncated": False,
            "scope": {"window": dict(window), "input_refs": [], "observation_points": []}})
        for record in raw_row.get("priority_events", []):
            metadata, event_id, source, timestamp, ip, *labels = record
            # Only the ingress checkpoint compresses identical, unique events.
            # Its real samples and most recent timestamp are preserved separately.
            weight = raw_row.get("priority_weights", {}).get(event_id, 1)
            environment = labels[0] if len(labels) == 1 and isinstance(labels[0], str) and ENVIRONMENT.fullmatch(labels[0]) else None
            if not isinstance(event_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", event_id):
                raise ValueError("Invalid priority event reference")
            if (key, event_id) in seen:
                if seen[(key, event_id)] != (metadata, source, timestamp, ip, environment):
                    raise ValueError("Conflicting priority event identity")
                continue
            instant = _utc(timestamp)
            if not start <= instant <= end:
                raise ValueError("Priority event outside selected window")
            if source not in ("csv", "syslog", "kafka", ""):
                raise ValueError("Invalid priority input reference")
            seen[(key, event_id)] = (metadata, source, timestamp, ip, environment)
            try:
                address = ipaddress.ip_address(ip)
                if getattr(address, "scope_id", None) is not None:
                    raise ValueError
            except ValueError:
                missing_ips[key] = missing_ips.get(key, 0) + weight
            facts, observations, coverage = event(metadata)
            if any(coverage[part] in ("partial", "unsupported")
                   for obs in observations for part in SENSITIVE_INPUTS.get(obs["direction"], ())):
                summary.setdefault("partial_sensitive_environments", set()).add(environment)
            facts["external_http"] = _or(_and(*_transport(obs)) for obs in observations)
            # The union is counted once per deduplicated event, before sampling observations.
            qualifies = _or([facts["confirmed_url_credential"], facts["external_http_sensitive"]])
            repeats = summary["o_events"]
            if qualifies is None:
                repeats.update(count=None, last_seen_at=None)
            elif qualifies and repeats["count"] is not None:
                repeats["count"] += weight
                if repeats["last_seen_at"] is None or instant > _utc(repeats["last_seen_at"]):
                    repeats["last_seen_at"] = instant.isoformat().replace("+00:00", "Z")
            summary["event_count"] += weight
            for name, value in facts.items():
                summary["facts"][name]["unknown_count" if value is None else "true_count" if value else "false_count"] += weight
            ref = "clickhouse:logs" + (":" + source if source else "")
            if ref not in summary["scope"]["input_refs"]:
                summary["scope"]["input_refs"].append(ref)
            for obs in observations:
                if obs["point_id"] and obs["point_id"] not in summary["scope"]["observation_points"]:
                    summary["scope"]["observation_points"].append(obs["point_id"])
                if len(summary["examples"]) < 20:
                    example = {**obs, "event_id": event_id, "input_ref": ref}
                    if environment is not None:
                        example["environment"] = environment
                    summary["examples"].append(example)
                else:
                    summary["examples_truncated"] = True
    for key, summary in summaries.items():
        if not summary["event_count"]:
            summary["o_events"]["count"] = None
        if "partial_sensitive_environments" in summary:
            summary["partial_sensitive_environments"] = sorted(summary["partial_sensitive_environments"], key=lambda env: env or "")
        for name in ("input_refs", "observation_points"):
            summary["scope"][name].sort()
        apis[key]["sade.priority_evidence"] = summary
        validate(summary, window)
        # No negative exposure verdict from a preview, ambiguous gateway mapping or missing source address.
        ip_evidence = apis[key].setdefault("sade.client_ips", {"ips": [], "truncated": False})
        ip_evidence["all_ips"] = sorted({str(ipaddress.ip_address(ip)) for ip in ips.get(key, [])})
        ip_evidence["unattributed_count"] = missing_ips.get(key, 0)
        ip_evidence["all_ips_complete"] = bool(summary["event_count"] and key in ips and not missing_ips.get(key))


def validate(summary, window):
    """Fixed aggregate contract guard, also available to the mapper. Never coerces counts or scopes."""
    if not isinstance(summary, dict):
        raise ValueError("Invalid priority evidence object")
    for example in summary.get("examples", []):
        if not isinstance(example, dict) or ("environment" in example and
                (not isinstance(example["environment"], str) or not ENVIRONMENT.fullmatch(example["environment"]))):
            raise ValueError("Invalid priority example environment")
    count = summary.get("event_count")
    version = summary.get("schema_version")
    if version not in (VERSION, SUMMARY_VERSION) or type(count) is not int or count < 0:
        raise ValueError("Invalid priority evidence count/version")
    if version != SUMMARY_VERSION and "partial_sensitive_environments" in summary:
        raise ValueError("Invalid partial sensitive inspection version")
    if not isinstance(summary.get("scope"), dict) or summary["scope"].get("window") != window:
        raise ValueError("Priority evidence scope mismatch")
    if not isinstance(summary.get("facts"), dict) or set(summary["facts"]) != set(SUMMARY_FACTS if version == SUMMARY_VERSION else FACTS):
        raise ValueError("Invalid priority facts")
    for counters in summary["facts"].values():
        if not isinstance(counters, dict) or set(counters) != {"true_count", "false_count", "unknown_count"} or any(type(n) is not int or n < 0 for n in counters.values()) or sum(counters.values()) != count:
            raise ValueError("Invalid priority fact counters")
    if version == SUMMARY_VERSION:
        facts = summary["facts"]
        if "partial_sensitive_environments" in summary:
            environments = summary["partial_sensitive_environments"]
            if (not isinstance(environments, list) or not environments
                    or len(environments) > facts["sensitive"]["unknown_count"] + facts["sensitive"]["true_count"]
                    or any(env is not None and (not isinstance(env, str) or not ENVIRONMENT.fullmatch(env)) for env in environments)
                    or len(set(environments)) != len(environments)):
                raise ValueError("Invalid partial sensitive inspection")
        totals = summary.get("o_events")
        if not isinstance(totals, dict) or set(totals) != {"count", "last_seen_at"}:
            raise ValueError("Invalid O event summary")
        n, last = totals["count"], totals["last_seen_at"]
        a, b = (facts[key]["true_count"] for key in ("external_http_sensitive", "confirmed_url_credential"))
        if not a <= facts["external_http"]["true_count"] <= facts["observed_http"]["true_count"]:
            raise ValueError("Contradictory external HTTP counts")
        if n is not None and (type(n) is not int or not count or not max(a, b) <= n <= min(count, a + b)):
            raise ValueError("Invalid distinct O event count")
        if last is not None and (not isinstance(last, str) or not (a or b) or
                                 not _utc(window["from"]) <= _utc(last) <= _utc(window["to"])):
            raise ValueError("Invalid O observation time")
