"""Policy tab core: Data Types rules, Access Scope test, YAML policies and the findings they produce.

TEMPORARY COPY. The backend image installs only libs/sade-common and apps/backend, so it cannot import the
workers. One piece is copied here until it moves to a shared package:
  - DEFAULT_INTERNAL, _networks, _in, classify: apps/analysis-worker/src/sade_analysis_worker/mapping/exposure.py
    (ExposureJudge.classify, as of 418e643)
compile_pattern and the 19 built-in types come from sade_common.sensitive, the one original.
"""

import fnmatch
import logging
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

import psycopg
import yaml
from psycopg import errors

from sade_common import sensitive
from sade_common.sensitive import compile_pattern, default_impacts, impact_overrides

from sade_backend import api_ref as api_refs
from sade_backend.services import akto_adapter, log_detection
from sade_backend.services.settings import VersionConflict

# ---- copy: analysis-worker mapping/exposure.py ----------------------------------------------------------------

DEFAULT_INTERNAL = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10")


def _networks(cidrs: Iterable[str]) -> list:
    found = []
    for cidr in cidrs:
        try:
            found.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue
    return found


def _ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _in(ip, networks: list) -> bool:
    return any(ip.version == n.version and ip in n for n in networks)


def classify(ips: Iterable[str], internal: list, partner: list) -> str:
    """ExposureJudge.classify with its networks passed in."""
    parsed = [ip for ip in (_ip(value) for value in ips) if ip is not None]
    if not parsed:
        return "unknown"
    is_partner = False
    for ip in parsed:
        if _in(ip, partner):
            is_partner = True
        elif not _in(ip, internal):
            return "public"
    return "partner" if is_partner else "internal"


# ---- Access Scope test ----------------------------------------------------------------------------------------


class InputError(ValueError):
    """Bad input the caller should fix (422). `loc` names the body field."""

    def __init__(self, msg: str, loc: list[Any] | None = None) -> None:
        super().__init__(msg)
        self.loc = loc or ["body"]


def scope_test(settings: dict[str, Any], client_ip: str, forwarded_for: list[str] | None) -> dict[str, Any]:
    """Same source address as log analysis: the forwarded address when there is one, else client.ip.

    For an X-Forwarded-For chain the first valid entry is the original client.
    """
    effective = next((v.strip() for v in forwarded_for or [] if _ip(v.strip()) is not None), None)
    if effective is None:
        if _ip(client_ip.strip()) is None:
            raise InputError("client_ip is not an IP address", ["body", "client_ip"])
        effective = client_ip.strip()
    internal_cidrs = list(settings.get("internal_networks") or DEFAULT_INTERNAL)
    partner_cidrs = [p["cidr"] for p in settings.get("partner_ips") or [] if p.get("cidr")]
    scope = classify([effective], _networks(internal_cidrs), _networks(partner_cidrs))
    ip = _ip(effective)
    matched = None
    if scope == "partner":
        matched = next(c for c in partner_cidrs if _in(ip, _networks([c])))
    elif scope == "internal":
        matched = next(c for c in internal_cidrs if _in(ip, _networks([c])))
    return {"scope": scope, "matched": matched, "effective_ip": str(ip)}


# ---- Data Types -----------------------------------------------------------------------------------------------

TYPE_IDS = [type_id for type_id, *_ in log_detection.TYPE_DEFS]
# Types log_detection.value_labels can find from a value alone (date, Luhn and JWT checks; no user-visible regex)
DEFAULT_RULES = {"enabled_types": TYPE_IDS, "custom_rules": []}
# Where saved Data Types rules take effect. CSV uploads read them on each upload (log_detection), and syslog and
# Kafka run them as the VRL backend writes into their mapping transforms when rules are saved.
# The code scan worker reads them when each classification starts (field rules only: declarations have no values).
RULES_APPLY_TO = ("csv_upload", "syslog", "kafka", "code_scan")
RULES_NOT_APPLIED_TO: tuple[str, ...] = ()


def clean_rules(enabled_types: list[str], custom_rules: list[dict[str, Any]],
                impacts: dict[str, str] | None = None, builtin_overrides: dict[str, dict] | None = None) -> dict[str, Any]:
    """Validated payload for ops.sensitive_rules. Raises InputError (422).

    impacts keeps only the levels that differ from the default, so a type left out follows default_impacts().
    """
    if len(set(enabled_types)) != len(enabled_types):
        raise InputError("enabled_types must be unique", ["body", "enabled_types"])
    unknown = [t for t in enabled_types if t not in TYPE_IDS]
    if unknown:
        raise InputError(f"unknown data type: {unknown[0]}", ["body", "enabled_types"])
    rules = []
    for i, rule in enumerate(custom_rules):
        loc = ["body", "custom_rules", i]
        if rule["type_id"] not in TYPE_IDS:
            raise InputError(f"unknown data type: {rule['type_id']}", [*loc, "type_id"])
        names = list(dict.fromkeys(n.strip() for n in rule.get("names") or []))
        pattern = rule.get("pattern")
        if rule["mode"] == "field":
            if not names:
                raise InputError("a field rule needs at least one field name", [*loc, "names"])
            if pattern:
                raise InputError("a field rule has no pattern; add a value rule instead", [*loc, "pattern"])
        else:
            if not pattern:
                raise InputError("a value rule needs a pattern", [*loc, "pattern"])
            try:
                compile_pattern(pattern)
            except ValueError as e:
                raise InputError(str(e), [*loc, "pattern"]) from None
        rules.append({"type_id": rule["type_id"], "mode": rule["mode"], "names": names,
                      "pattern": pattern if rule["mode"] == "value" else None, "enabled": rule.get("enabled", True),
                      # kept only when on, so a payload without exact rules is stored as before
                      **({"exact": True} if rule["mode"] == "field" and rule.get("exact") is True else {})})
    defaults, changed = default_impacts(), {}
    for type_id, level in (impacts or {}).items():
        try:
            impact_overrides({"impacts": {type_id: level}}, strict=True)
        except ValueError as e:
            raise InputError(str(e), ["body", "impacts", type_id]) from None
        if level != defaults.get(type_id):
            changed[type_id] = level
    payload = {"enabled_types": [t for t in TYPE_IDS if t in enabled_types], "custom_rules": rules}
    if changed:
        payload["impacts"] = {t: changed[t] for t in TYPE_IDS if t in changed}
    overrides = {}
    for rid, change in (builtin_overrides or {}).items():
        try:
            overrides.update(sensitive.clean_builtin_overrides({rid: change}))
        except ValueError as e:
            raise InputError(str(e), ["body", "builtin_overrides", rid]) from None
    if overrides:
        payload["builtin_overrides"] = overrides
    return payload


def catalog(version: int, payload: dict[str, Any]) -> dict[str, Any]:
    """GET /rules/sensitive body: the 19 built-in types with their built-in and custom rules."""
    enabled = set(payload.get("enabled_types", TYPE_IDS))
    custom = payload.get("custom_rules", [])
    defaults, impacts = default_impacts(), impact_overrides(payload)
    builtin = sensitive.builtin_rule_defaults()
    overrides = {}
    for rid, change in (payload.get("builtin_overrides") or {}).items():
        try:
            overrides.update(sensitive.clean_builtin_overrides({rid: change}))
        except ValueError:
            pass  # like detection (_effective): a saved edit builtin.json no longer has is not applied
    types = []
    for type_id, label, category, _sensitivity, names in log_detection.TYPE_DEFS:
        rules = [{"id": rid, "mode": original["mode"],
                  **{k: overrides.get(rid, original)[k] for k in ("names", "pattern", "enabled")},
                  "exact": bool(overrides.get(rid, {}).get("exact")), "builtin": True, "modified": rid in overrides, "default_names": original["names"],
                  "default_pattern": original["pattern"], "validator": original.get("validator")}
                 for rid, original in builtin.items() if original["type_id"] == type_id]
        rules += [{"id": f"rule_{i + 1}", "mode": r["mode"], "names": r["names"], "pattern": r["pattern"],
                   "enabled": r["enabled"], "exact": r.get("exact") is True and r["mode"] == "field", "builtin": False}
                  for i, r in enumerate(custom) if r["type_id"] == type_id]
        types.append({"id": type_id, "label": label, "category": category, "enabled": type_id in enabled,
                      "builtin": True, "rules": rules, "impact": impacts.get(type_id, defaults[type_id]),
                      "default_impact": defaults[type_id]})
    return {"version": version, "read_only": False, "applies_to": list(RULES_APPLY_TO),
            "not_applied_to": list(RULES_NOT_APPLIED_TO), "types": types}


def current_rules(conn: psycopg.Connection) -> tuple[int, dict[str, Any]]:
    row = conn.execute("SELECT version, payload FROM ops.sensitive_rules ORDER BY version DESC LIMIT 1").fetchone()
    if row is None:
        raise RuntimeError("ops.sensitive_rules has no rows")
    return row["version"], row["payload"]


def save_rules(conn: psycopg.Connection, base_version: int, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """New version, like PATCH /settings: base_version must be current; a race on the same base is a conflict."""
    version, _ = current_rules(conn)
    if version != base_version:
        raise VersionConflict(base_version, version)
    try:
        with conn.transaction():
            row = conn.execute("INSERT INTO ops.sensitive_rules (version, payload) VALUES (%s, %s::jsonb)"
                               " RETURNING version, payload", (base_version + 1, json.dumps(payload))).fetchone()
    except errors.UniqueViolation:
        raise VersionConflict(base_version, None) from None
    return row["version"], row["payload"]


def _leaves(sample: str) -> tuple[list[str], list[str]]:
    """(field names, values) of a JSON sample; a sample that is not a JSON object or array is one name and value."""
    try:
        doc = json.loads(sample)
    except (ValueError, RecursionError):
        return [sample], [sample]
    if not isinstance(doc, (dict, list)):
        return [sample], [sample if not isinstance(doc, str) else doc]
    names, values, stack = [], [], [doc]
    while stack:
        node = stack.pop()
        items = node.items() if isinstance(node, dict) else enumerate(node)
        for key, value in items:
            if isinstance(node, dict):
                names.append(str(key))
            if isinstance(value, (dict, list)):
                stack.append(value)
            elif isinstance(value, str) or isinstance(value, (int, float)) and not isinstance(value, bool):
                values.append(str(value))
    return names, values


def rule_test(mode: str, names: list[str] | None, pattern: str | None, sample: str,
              builtin_rule_id: str | None = None) -> dict[str, Any]:
    """Run one rule on a sample the user typed. Nothing is stored.

    field: names are compared like log detection (case, `-`, `_`, camelCase ignored).
    value: the pattern must match a whole value (the code-worker rule meaning), JSON leaves one by one.
    Patterns go through compile_pattern, which refuses the shapes that backtrack exponentially (422), so a run
    is bounded by the sample length (at most 10,000 characters).
    """
    keys, values = _leaves(sample)
    if builtin_rule_id is not None:
        definition = sensitive.builtin_rule_defaults().get(builtin_rule_id)
        if definition is None or definition["mode"] != mode:
            raise InputError("Select a built-in rule with the same matching method.", ["body", "builtin_rule_id"])
        draft = {"names": names or [], "pattern": pattern} if mode == "value" else {"names": names or []}
        try:
            overrides = sensitive.clean_builtin_overrides({builtin_rule_id: draft})
        except ValueError as e:
            raise InputError(str(e), ["body", "pattern" if mode == "value" else "names"]) from None
        ruleset = sensitive.effective({"builtin_overrides": overrides})
        if mode == "field":
            found = [key for key in keys if definition["type_id"] in ruleset.field_types(key)]
        else:
            rule = next(r for r in ruleset.value_rules if r.type_id == definition["type_id"] and r.id == definition["value_id"])
            found = [value for value in values if rule.hit(value)]
        found = list(dict.fromkeys(found))[:50]
        return {"matched": bool(found), "matches": found}
    if mode == "field":
        if not names:
            raise InputError("a field rule needs at least one field name", ["body", "names"])
        wanted = {log_detection.name_key(n) for n in names}
        found = [k for k in keys if log_detection.name_key(k) in wanted]
    else:
        if not pattern:
            raise InputError("a value rule needs a pattern", ["body", "pattern"])
        try:
            regex = compile_pattern(pattern)
        except ValueError as e:
            raise InputError(str(e), ["body", "pattern"]) from None
        found = [v for v in values if regex.fullmatch(v)]
    found = list(dict.fromkeys(found))[:50]
    return {"matched": bool(found), "matches": found}


# ---- Policies: YAML v0 ----------------------------------------------------------------------------------------

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
ID = re.compile(r"[a-z0-9][a-z0-9_-]{1,63}")
OWASP = re.compile(r"API(10|[1-9]):20\d\d")

CATALOG_FILE = Path(__file__).with_name("policy_catalog.yaml")
_CATALOG = yaml.safe_load(CATALOG_FILE.read_text(encoding="utf-8"))
SIGNATURES: dict[str, list[str]] = _CATALOG["signatures"]

_EXTERNAL = ("public", "none", "unknown")
_EXPOSURE = ("public", "partner", "internal", "unknown")
_AUTH = ("required", "none", "mismatch", "unknown")
_STATUS = ("documented", "not_in_spec", "shadow", "unknown")
_USAGE = ("route_not_found", "ok", "no_logs_for_service", "not_called", "undetermined",
          "gateway_not_called", "gateway_scope_incomplete")
_NODE = ("service", "clients", "database", "external", "host")
_EDGE = ("http", "route", "database")

# field -> (kind, allowed values). kind: enum (one value), bool, labels (a set of type ids), text, number.
# Every field is a value GET /apis/{ref} (ApiDetail) or GET /flow already returns, or one computed from those
# values across the APIs of the same run (older_version_live, undocumented_method).
FIELDS: dict[str, dict[str, tuple[str, tuple[str, ...] | None]]] = {
    "api": {
        "external": ("enum", _EXTERNAL),
        "exposure": ("enum", _EXPOSURE),
        "auth": ("enum", _AUTH),  # access.auth_summary
        "status": ("enum", _STATUS),
        "deployment_state": ("enum", ("shadow", "zombie")),
        "usage_reason": ("enum", _USAGE),  # usage.reason
        "path_signature": ("enum", tuple(SIGNATURES)),  # signature group the path template matches, else null
        "service": ("text", None),
        "method": ("text", None),
        "gateway_bypass": ("bool", None),
        "reachable": ("bool", None),
        "in_code": ("bool", None),
        "in_spec": ("bool", None),
        "in_log": ("bool", None),
        "has_2xx": ("bool", None),  # usage.status_counts has a 2xx code
        "older_version_live": ("bool", None),  # /v1/x answers 2xx while /v2/x of the same service and method does too
        "undocumented_method": ("bool", None),  # seen in logs, not in the spec, while the spec has this path
        "calls": ("number", None),
        "error_rate_5xx": ("number", None),  # 5xx share of usage.status_counts; null without calls
        "sensitive": ("bool", None),
        "sensitive_types": ("labels", None),
        "request_sensitive": ("bool", None),
        "request_sensitive_types": ("labels", None),
        "response_sensitive": ("bool", None),
        "response_sensitive_types": ("labels", None),
        "url_sensitive_types": ("labels", None),  # fields in the path or the query string
    },
    "flow": {
        "kind": ("enum", _EDGE),
        "source_type": ("enum", _NODE),
        "destination": ("enum", _NODE),  # node type of the edge target
        "observed": ("bool", None),
        # both directions; on a database edge the edge labels (estimated from the APIs' reads and writes)
        "sensitive": ("bool", None),
        "sensitive_types": ("labels", None),
        # per direction, from the edge's APIs; unknown (null, matches no condition) on a database edge
        "request_sensitive": ("bool", None),
        "request_sensitive_types": ("labels", None),
        "response_sensitive": ("bool", None),
        "response_sensitive_types": ("labels", None),
    },
}
NUMBER_OPS = ("gte", "gt", "lte", "lt")


@dataclass(frozen=True)
class Policy:
    id: str
    name: str
    severity: str
    category: str
    owasp: str | None
    target: str
    scope: dict[str, Any]
    assert_: dict[str, Any]
    template: Any = None  # akto_adapter.Template for an Akto policy; None for SADE YAML


LANGS = ("en", "ko")
KO = yaml.safe_load(CATALOG_FILE.with_name("policy_catalog.ko.yaml").read_text(encoding="utf-8"))
OWASP_BY_CATEGORY = {"auth": "API2:2023", "data": "API3:2023", "inventory": "API9:2023", "exposure": "API8:2023",
                     "headers": "API8:2023", "availability": "API4:2023", "egress": None}
CATEGORY_LABELS = {"auth": "Authentication & access control", "data": "Sensitive data exposure",
                   "inventory": "API inventory", "exposure": "Exposed admin, debug and config paths",
                   "headers": "Security headers & cookies", "availability": "Rate limiting & availability",
                   "egress": "Data egress"}
# Evidence sentences (11-10). The stored evidence is the values the verdict used ("field=value, …"); each language
# turns it into a sentence: the policy's template when the stored fields are the ones the built-in policy uses,
# else one phrase per field (an edited policy). English in policy_catalog.yaml, Korean in policy_catalog.ko.yaml.
EVIDENCE = {"en": _CATALOG["evidence"], "ko": KO["evidence"]}


@dataclass(frozen=True)
class CatalogEntry:
    id: str
    format: str  # sade | akto
    availability: str  # ready | needs_data | unsupported
    data_needed: tuple[str, ...]
    akto_ref: str | None
    yaml: str  # the built-in YAML (Akto: the file as published)
    name: str  # English originals
    summary: str
    impact: str
    remediation: str
    unsupported_reason: str | None = None
    template: Any = None  # akto_adapter.Template
    default_enabled: bool = True  # false: weak evidence, off until someone turns it on (OFF_REASONS)
    off_reason: str | None = None  # key of OFF_REASONS

    def off_reason_in(self, lang: str = "en") -> str | None:
        if self.off_reason is None:
            return None
        return (KO["off_reasons"].get(self.off_reason) if lang == "ko" else None) or OFF_REASONS[self.off_reason]

    def texts(self, lang: str = "en") -> dict[str, str]:
        out = {"summary": self.summary, "impact": self.impact, "remediation": self.remediation}
        if lang == "ko":
            out.update({k: v for k, v in (KO["policies"].get(self.id) or {}).items() if k in out and v})
        return out

    def name_in(self, lang: str = "en") -> str:
        return (KO["policies"].get(self.id) or {}).get("name") or self.name if lang == "ko" else self.name

    def unsupported_reason_in(self, lang: str = "en") -> str | None:
        reason = self.unsupported_reason
        if reason is None or lang != "ko":
            return reason
        words = KO["unsupported"]
        if reason in words["exact"]:
            return words["exact"][reason]
        return next((ko + reason[len(en):] for en, ko in words["prefix"].items() if reason.startswith(en)), reason)

    def data_needed_in(self, lang: str = "en") -> list[str]:
        return [KO["data_needed"].get(d, d) if lang == "ko" else d for d in self.data_needed]


# Akto category → SADE category; SM (Security Misconfiguration) passive checks are sorted by what they look at.
_AKTO_CATEGORY = {"MHH": "headers", "CORS": "headers", "NO_AUTH": "headers", "SVD": "headers", "SM": "exposure"}
_AKTO_DATA = {"GOOGLE_API_KEY_DISCLOSURE", "HASH_DISCLOSURE", "SOURCE_CODE_DISCLOSURE", "JWT_SIGNING_IN_CLIENT_SIDE"}
_AKTO_HEADERS = {"ACTIVEMQ_SERVER_VERSION_DISCLOSED", "APACHE_SERVER_VERSION_DISCLOSED", "NGINX_SERVER_VERSION_DISCLOSED"}
_GENERIC_REMEDIATION = "Review the configuration behind this check and restrict or remove what it exposes."


def akto_id(template) -> str:
    return "akto-" + template.id.lower().replace("_", "-")


def akto_category(template) -> str:
    if template.id in _AKTO_DATA:
        return "data"
    if template.id in _AKTO_HEADERS:
        return "headers"
    return _AKTO_CATEGORY.get((template.info.get("category") or {}).get("name"), "exposure")


def _one_line(text) -> str:
    return " ".join(str(text or "").split())


# Why a policy is off by default (11-10). The policy still works as written once it is turned on.
OFF_REASONS = {
    "path_2xx": "Off by default: it judges only whether the path got a 2xx response. SPA and nginx setups often "
                "answer any path with 200 and the home page, and SADE does not store response bodies to tell the two "
                "apart, so it can report exposures that are not there. Check the API first, then turn it on.",
    "egress_allowlist": "Off by default: there is no allowlist of approved destinations yet, so every external call "
                        "that sends sensitive data is reported. Review the destinations, then turn it on.",
    "egress_gateway": "Off by default: the flow does not mark gateways or egress proxies yet, so every service call "
                      "to an external destination is reported. Review the calls, then turn it on.",
}


def _sade_entry(p: dict) -> CatalogEntry:
    info = yaml.safe_load(p["yaml"])["info"]
    return CatalogEntry(p["id"], "sade", p["availability"], tuple(p.get("data_needed") or ()), p.get("akto_ref"),
                        p["yaml"], info["name"], p["summary"], p["impact"], p["remediation"],
                        default_enabled=p.get("default_enabled", True), off_reason=p.get("off_reason"))


def _akto_entry(t) -> CatalogEntry:
    probe = t.kind == "path_probe"  # judged by the response code on a path alone: off by default, like path_2xx
    return CatalogEntry(akto_id(t), "akto", t.availability, tuple(t.data_needed), t.id, t.text, _one_line(t.info.get("name")),
                        _one_line(t.info.get("description")), _one_line(t.info.get("impact")),
                        akto_adapter.remediation(t) or _GENERIC_REMEDIATION, t.unsupported, t,
                        default_enabled=not probe, off_reason="path_2xx" if probe else None)


AKTO_TEMPLATES = akto_adapter.load()
CATALOG: dict[str, CatalogEntry] = {e.id: e for e in [*map(_sade_entry, _CATALOG["policies"]),
                                                       *map(_akto_entry, AKTO_TEMPLATES)]}
# Ready Akto path probes: the paths they cover are left out of the SADE signatures, so one path is one finding.
AKTO_PROBES = [t for t in AKTO_TEMPLATES if t.kind == "path_probe" and t.availability == "ready"]

# OWASP API Security Top 10 2023, in order (GET /overview/policy-summary by_owasp).
OWASP_TOP10 = [
    ("API1:2023", "Broken Object Level Authorization"),
    ("API2:2023", "Broken Authentication"),
    ("API3:2023", "Broken Object Property Level Authorization"),
    ("API4:2023", "Unrestricted Resource Consumption"),
    ("API5:2023", "Broken Function Level Authorization"),
    ("API6:2023", "Unrestricted Access to Sensitive Business Flows"),
    ("API7:2023", "Server Side Request Forgery"),
    ("API8:2023", "Security Misconfiguration"),
    ("API9:2023", "Improper Inventory Management"),
    ("API10:2023", "Unsafe Consumption of APIs"),
]


class PolicyInvalid(ValueError):
    def __init__(self, problems: list[dict[str, Any]]) -> None:
        super().__init__(problems[0]["msg"])
        self.problems = problems


YAML_MAX_NODES = 5000
YAML_MAX_DEPTH = 32


def compose_bounded(text: str):
    """yaml.compose, refusing aliases (a node reached twice: `*name`, including cycles), nesting deeper than
    YAML_MAX_DEPTH and more than YAML_MAX_NODES nodes, so a short document cannot expand into a huge or endless one.
    Raises PolicyInvalid; YAMLError passes through."""
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    seen: set[int] = set()
    stack = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if node is None:
            continue
        if id(node) in seen:
            raise PolicyInvalid([{"line": node.start_mark.line + 1, "msg": "YAML aliases (*name) are not supported in policies"}])
        seen.add(id(node))
        if depth > YAML_MAX_DEPTH:
            raise PolicyInvalid([{"line": node.start_mark.line + 1, "msg": f"YAML nested deeper than {YAML_MAX_DEPTH} levels"}])
        if len(seen) > YAML_MAX_NODES:
            raise PolicyInvalid([{"line": node.start_mark.line + 1, "msg": f"YAML with more than {YAML_MAX_NODES} nodes"}])
        if isinstance(node, yaml.MappingNode):
            stack.extend((n, depth + 1) for pair in node.value for n in pair)
        elif isinstance(node, yaml.SequenceNode):
            stack.extend((n, depth + 1) for n in node.value)
    return root


def _key_lines(node, path=(), out=None, problems=None):
    """1-based line of every mapping key, by key path; duplicate keys are reported (safe_load keeps the last).
    `node` comes from compose_bounded: no node is reached twice, so this ends."""
    out = {} if out is None else out
    if isinstance(node, yaml.MappingNode):
        seen = set()
        for key, value in node.value:
            name = key.value if isinstance(key, yaml.ScalarNode) else None
            if name in seen and problems is not None:
                problems.append({"line": key.start_mark.line + 1, "msg": f"duplicate key: {name}"})
            seen.add(name)
            out[path + (name,)] = key.start_mark.line + 1
            _key_lines(value, path + (name,), out, problems)
    return out


@lru_cache(maxsize=1024)
def parse_policy(text: str, *, info_only: bool = False) -> Policy:
    """YAML v0 → Policy. Raises PolicyInvalid with every problem found. PyYAML safe_load: no tags, no code.

    info_only: a needs_data catalog entry, which has id and info but no conditions yet.
    """
    problems: list[dict[str, Any]] = []
    try:
        lines = _key_lines(compose_bounded(text), problems=problems)
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        raise PolicyInvalid([{"line": mark.line + 1 if mark else None,
                              "msg": f"YAML: {getattr(e, 'problem', None) or e}"}]) from None

    def bad(path: tuple, msg: str) -> None:
        line = next((lines[path[:n]] for n in range(len(path), 0, -1) if path[:n] in lines), None)
        problems.append({"line": line, "msg": msg})

    if not isinstance(doc, dict):
        raise PolicyInvalid([{"line": 1, "msg": "a policy is a mapping with id, info, scope and assert"}])
    for key in doc:
        if key not in ("id", "info", "target", "scope", "assert"):
            bad((key,), f"unknown key: {key}")
    policy_id = doc.get("id")
    if not isinstance(policy_id, str) or not ID.fullmatch(policy_id):
        bad(("id",), "id: 2-64 lowercase letters, digits, '-' or '_'")
    info = doc.get("info")
    name = severity = category = owasp = None
    if not isinstance(info, dict):
        bad(("info",), "info must be a mapping with name, severity and category")
    else:
        for key in info:
            if key not in ("name", "severity", "category", "owasp"):
                bad(("info", key), f"unknown key: info.{key}")
        name, severity, category, owasp = (info.get(k) for k in ("name", "severity", "category", "owasp"))
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 100:
            bad(("info", "name"), "info.name: text of 1-100 characters")
        if severity not in SEVERITY_ORDER:
            bad(("info", "severity"), "info.severity: one of " + ", ".join(SEVERITY_ORDER))
        if not isinstance(category, str) or not 1 <= len(category.strip()) <= 50:
            bad(("info", "category"), "info.category: text of 1-50 characters")
        if owasp is not None and (not isinstance(owasp, str) or not OWASP.fullmatch(owasp)):
            bad(("info", "owasp"), "info.owasp: an OWASP API Top 10 id such as API2:2023")
    target = doc.get("target", "api")
    if not isinstance(target, str) or target not in FIELDS:
        bad(("target",), "target: api or flow")
        target = "api"
    sections = {}
    for section in ("scope", "assert"):
        conditions = doc.get(section)
        if conditions is None:
            conditions = {}
        if not isinstance(conditions, dict):
            bad((section,), f"{section} must be a mapping of field: condition")
            conditions = {}
        elif section == "assert" and not conditions and not info_only:
            bad((section,), "assert needs at least one condition")
        for field, condition in conditions.items():
            msg = _check_condition(target, field, condition)
            if msg:
                bad((section, field), f"{section}.{field}: {msg}")
        sections[section] = conditions
    if problems:
        raise PolicyInvalid(problems)
    return Policy(id=policy_id, name=name.strip(), severity=severity, category=category.strip(), owasp=owasp,
                  target=target, scope=sections["scope"], assert_=sections["assert"])


def _check_condition(target: str, field: Any, condition: Any) -> str | None:
    """value (equals; for labels: contains), [values] (any of), {not: value or [values]}; numbers: {gte|gt|lte|lt: n}."""
    if field not in FIELDS[target]:
        return f"unknown field for target {target}; use one of " + ", ".join(FIELDS[target])
    kind, allowed = FIELDS[target][field]
    if kind == "number":
        if not isinstance(condition, dict) or len(condition) != 1 or next(iter(condition)) not in NUMBER_OPS:
            return "{gte|gt|lte|lt: number}"
        value = next(iter(condition.values()))
        return None if isinstance(value, (int, float)) and not isinstance(value, bool) else "{gte|gt|lte|lt: number}"
    negated = isinstance(condition, dict)
    if negated:
        if set(condition) != {"not"}:
            return "the only operator is {not: ...}"
        condition = condition["not"]
    values = condition if isinstance(condition, list) else [condition]
    if not values or len(values) > 50:
        return "give 1-50 values"
    if kind == "bool":
        if isinstance(condition, list) or not isinstance(condition, bool):
            return "true or false"
        return None
    if any(not isinstance(v, str) for v in values):
        return "text values"
    if kind == "enum" and any(v not in allowed for v in values):
        return "one of " + ", ".join(allowed)
    if kind == "labels" and any(v not in TYPE_IDS for v in values):
        return "data type ids such as email, card_number"
    return None


def _matches(kind: str, actual: Any, condition: Any) -> bool:
    if kind == "number":
        op, limit = next(iter(condition.items()))
        if actual is None:
            return False
        return {"gte": actual >= limit, "gt": actual > limit, "lte": actual <= limit, "lt": actual < limit}[op]
    if actual is None:
        return False  # not judged (unknown): matches no condition, {not: ...} included
    negated = isinstance(condition, dict)
    if negated:
        condition = condition["not"]
    wanted = condition if isinstance(condition, list) else [condition]
    if kind == "labels":
        hit = bool(set(actual) & set(wanted))
    else:
        hit = actual in wanted
    return hit != negated


def _all(policy: Policy, conditions: dict[str, Any], facts: dict[str, Any]) -> bool:
    fields = FIELDS[policy.target]
    return all(_matches(fields[f][0], facts.get(f), c) for f, c in conditions.items())


def _labels(fields: list[dict[str, Any]], *, direction: str | None = None, parts: tuple[str, ...] = ()) -> list[str]:
    found = set()
    for f in fields or []:
        if (direction is None or f.get("direction") == direction) and (not parts or f.get("part") in parts):
            found |= set((f.get("sensitive") or {}).get("labels") or [])
    return sorted(found)


def signature_of(path: str | None) -> str | None:
    text = (path or "").lower().rstrip("/") or "/"
    return next((group for group, patterns in SIGNATURES.items() if any(fnmatch.fnmatchcase(text, p) for p in patterns)),
                None)


def status_codes(payload: dict[str, Any]) -> list[int]:
    counts = (payload.get("sade.usage") or {}).get("status_counts") or {}
    return sorted(int(code) for code, n in counts.items() if str(code).isdigit() and n)


def api_facts(payload: dict[str, Any]) -> dict[str, Any]:
    """Policy fields from one result.inventory payload (the same values ApiDetail returns)."""
    sources = payload.get("sade.sources") or {}
    fields = payload.get("sade.fields") or []
    usage = payload.get("sade.usage") or {}
    counts = {str(k): v for k, v in (usage.get("status_counts") or {}).items() if isinstance(v, int)}
    total = sum(counts.values())
    labels = sorted(set(payload.get("sade.sensitive_labels") or []))
    request, response = _labels(fields, direction="request"), _labels(fields, direction="response")
    return {
        "external": payload.get("sade.external"),
        "exposure": payload.get("sade.exposure"),
        "auth": (payload.get("sade.access") or {}).get("auth_summary", "unknown"),
        "status": payload.get("sade.status"),
        "deployment_state": payload.get("sade.state_value"),
        "usage_reason": usage.get("reason"),
        "path_signature": (None if any(akto_adapter.probe_hits(t, payload.get("sade.path_template")) for t in AKTO_PROBES)
                           else signature_of(payload.get("sade.path_template"))),
        "service": payload.get("sade.service"),
        "method": payload.get("http.request.method"),
        "gateway_bypass": payload.get("sade.gateway_bypass"),
        "reachable": payload.get("sade.reachable"),
        "in_code": sources.get("code"), "in_spec": sources.get("spec"), "in_log": sources.get("log"),
        "has_2xx": any(k.startswith("2") and n for k, n in counts.items()),
        "older_version_live": False,
        "undocumented_method": False,
        "calls": usage.get("calls"),
        "error_rate_5xx": (sum(n for k, n in counts.items() if k.startswith("5")) / total) if total else None,
        "sensitive": bool(labels), "sensitive_types": labels,
        "request_sensitive": bool(request), "request_sensitive_types": request,
        "response_sensitive": bool(response), "response_sensitive_types": response,
        "url_sensitive_types": _labels(fields, parts=("path", "query")),
    }


_VERSION = re.compile(r"v(\d+)")


def inventory_facts(inventory: list[dict[str, Any]]) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """api_facts of every API, plus the two facts that compare APIs of the same run."""
    rows = [(payload, api_facts(payload)) for payload in inventory]
    versions: dict[tuple, list[tuple[int, dict[str, Any]]]] = {}
    spec_paths = {(p.get("sade.service"), p.get("sade.path_key")) for p, f in rows if f["in_spec"]}
    for payload, facts in rows:
        segments = (payload.get("sade.path_template") or "").split("/")
        for i, segment in enumerate(segments):
            m = _VERSION.fullmatch(segment.lower())
            if m:
                key = (facts["service"], facts["method"], "/".join(segments[:i] + ["{v}"] + segments[i + 1:]))
                versions.setdefault(key, []).append((int(m.group(1)), facts))
                break
        if facts["in_log"] and not facts["in_spec"] and (facts["service"], payload.get("sade.path_key")) in spec_paths:
            facts["undocumented_method"] = True
    for group in versions.values():
        newest = max(v for v, _ in group)
        if any(v == newest and f["has_2xx"] for v, f in group):
            for v, facts in group:
                if v < newest and facts["has_2xx"]:
                    facts["older_version_live"] = True
    return rows


def edge_facts(edge: dict[str, Any], nodes: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """A database edge has no APIs (`apis: []`) and keeps its sensitive types in `labels`, merged over reads and
    writes (mapping/flow.py): its request and response facts are unknown, `sensitive_types` are the labels."""
    facts = {
        "kind": edge.get("kind"),
        "source_type": (nodes.get(edge.get("source")) or {}).get("type"),
        "destination": (nodes.get(edge.get("target")) or {}).get("type"),
        "observed": edge.get("observed"),
    }
    if edge.get("kind") == "database":
        labels = sorted(set(edge.get("labels") or []))
        return {**facts, "sensitive": bool(labels), "sensitive_types": labels,
                "request_sensitive": None, "request_sensitive_types": None,
                "response_sensitive": None, "response_sensitive_types": None}
    apis = edge.get("apis") or []
    request = sorted({label for a in apis for label in a.get("request_labels") or []})
    response = sorted({label for a in apis for label in a.get("response_labels") or []})
    both = sorted(set(request) | set(response))
    return {**facts, "sensitive": bool(both), "sensitive_types": both,
            "request_sensitive": bool(request), "request_sensitive_types": request,
            "response_sensitive": bool(response), "response_sensitive_types": response}


def _show(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return f"{value:.3f}".rstrip("0").rstrip(".")
    if isinstance(value, list):
        return "[" + ", ".join(value) + "]"
    return "null" if value is None else str(value)


def evidence(policy: Policy, facts: dict[str, Any]) -> str:
    """The values the verdict used, scope first (no field values, only labels and verdicts). Stored as is;
    render_evidence makes the sentence in the reader's language."""
    used = list(dict.fromkeys([*policy.scope, *policy.assert_]))
    return ", ".join(f"{f}={_show(facts.get(f))}" for f in used)


def _split_values(values: str) -> dict[str, str] | None:
    """"a=1, b=[x, y]" → {"a": "1", "b": "[x, y]"}; None when the text is not in that form."""
    parts, depth, start = [], 0, 0
    for i, ch in enumerate(values):
        depth += {"[": 1, "]": -1}.get(ch, 0)
        if depth == 0 and values.startswith(", ", i):
            parts.append(values[start:i])
            start = i + 2
    parts.append(values[start:])
    out = {}
    for part in parts:
        key, sep, value = part.partition("=")
        if not sep or not key or key in out:
            return None
        out[key] = value
    return out


def _items(value: str) -> list[str]:
    inner = value[1:-1] if value.startswith("[") and value.endswith("]") else value
    return [v for v in inner.split(", ") if v]


def _phrase(field: str, value: str, words: dict[str, Any]) -> str:
    """One stored value as the reader sees it: data type names, a percentage, a list of codes."""
    if field.endswith("sensitive_types"):
        names = [words["type_names"].get(v, v) for v in _items(value)]
        return ", ".join(names) or words["none"]
    if field == "error_rate_5xx":
        try:
            return f"{float(value) * 100:.1f}".rstrip("0").rstrip(".") + "%"
        except ValueError:
            return value
    if field == "response_code":
        return ", ".join(_items(value)) or words["none"]
    return words["values"].get(value, value)


def _expected_fields(entry: "CatalogEntry") -> tuple[str, ...]:
    if entry.template is not None:
        return ("path", "response_code") if entry.template.kind == "path_probe" else ("response_code",)
    try:
        policy = parse_policy(entry.yaml)
    except PolicyInvalid:
        return ()
    return tuple(dict.fromkeys([*policy.scope, *policy.assert_]))


def render_evidence(values: str | None, policy_id: str, lang: str = "en") -> str | None:
    """The stored values as a sentence in `lang` (en when unknown). Values (paths, codes, counts) are kept as found."""
    if values is None:
        return None
    words = EVIDENCE.get(lang) or EVIDENCE["en"]
    fields = _split_values(values)
    if fields is None:
        return f"{words['fallback']}: {values}"
    entry = CATALOG.get(policy_id)
    if entry is not None:
        if entry.template is not None:
            template = words["akto"]["path_probe" if entry.template.kind == "path_probe" else "match"]
        else:
            template = words["policies"].get(policy_id)
        if template and tuple(fields) == _expected_fields(entry):
            return template.format(**{f: _phrase(f, v, words) for f, v in fields.items()})
    phrases = [f"{words['fields'].get(f, f)} {_phrase(f, v, words)}" for f, v in fields.items()]
    return f"{words['fallback']}: {', '.join(phrases)}."


def _judge(policy: Policy, payload: dict[str, Any], facts: dict[str, Any]) -> tuple[bool, bool, str]:
    """(applicable, violated, values) of one API policy on one API."""
    if policy.template is not None:
        return akto_adapter.judge(policy.template, payload)
    if not _all(policy, policy.scope, facts):
        return False, False, ""
    violated = _all(policy, policy.assert_, facts)
    return True, violated, evidence(policy, facts) if violated else ""


def finding_id(policy_id: str, kind: str, ref: str) -> str:
    return hashlib.sha256(f"{policy_id}|{kind}|{ref}".encode()).hexdigest()[:16]


def _api_target(payload: dict[str, Any]) -> dict[str, Any]:
    method, path = payload.get("http.request.method"), payload.get("sade.path_template")
    return {"kind": "api", "ref": api_refs.encode(payload.get("sade.api_key", "")), "method": method, "path": path,
            "label": f"{method} {path}"}


def _finding(policy: Policy, target: dict[str, Any], text: str, codes: list[int]) -> dict[str, Any]:
    return {"id": finding_id(policy.id, target["kind"], target["ref"]), "policy_id": policy.id,
            "policy_name": policy.name, "category": policy.category, "owasp": policy.owasp,
            "severity": policy.severity, "target": target, "evidence": text, "response_codes": codes}


def evaluate(policies: list[Policy], inventory: list[dict[str, Any]], flow: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Findings of these policies over one run, most severe first."""
    found = []
    nodes = {n.get("id"): n for n in (flow or {}).get("nodes") or []}
    api_rows = inventory_facts(inventory)
    edge_rows = [(edge, edge_facts(edge, nodes)) for edge in (flow or {}).get("edges") or []]
    for policy in policies:
        if policy.target == "api":
            for payload, facts in api_rows:
                _applicable, violated, values = _judge(policy, payload, facts)
                if violated:
                    found.append(_finding(policy, _api_target(payload), values, status_codes(payload)))
        else:
            for edge, facts in edge_rows:
                if _all(policy, policy.scope, facts) and _all(policy, policy.assert_, facts):
                    source = (nodes.get(edge.get("source")) or {}).get("label") or edge.get("source")
                    target = (nodes.get(edge.get("target")) or {}).get("label") or edge.get("target")
                    found.append(_finding(policy, {"kind": "flow", "ref": edge.get("id", ""), "method": None,
                                                   "path": None, "label": f"{source} → {target}"},
                                          evidence(policy, facts), []))
    found.sort(key=lambda f: (SEVERITY_ORDER.index(f["severity"]), f["policy_id"], f["target"]["label"], f["id"]))
    return found


def check_api(items: list[dict[str, Any]], inventory: list[dict[str, Any]], api_key: str,
              stored: set[str], lang: str = "en") -> dict[str, Any] | None:
    """Every policy on one API: pass, fail, not_applicable (scope does not cover it) or needs_data.

    Only API policies apply (a flow policy's target is an edge, not this API). total counts pass + fail.
    `stored`: finding ids kept in ops.findings, for finding_id.
    """
    rows = inventory_facts(inventory)
    row = next(((p, f) for p, f in rows if p.get("sade.api_key") == api_key), None)
    if row is None:
        return None
    payload, facts = row
    target = _api_target(payload)
    out = []
    for item in items:
        policy: Policy = item["policy"]
        status, text = "not_applicable", None
        if item["availability"] != "ready":
            status = "needs_data"  # needs_data and unsupported: not evaluated
        elif not item["enabled"]:
            status = "disabled"  # off: not judged, not in passed / total
        elif policy.target != "api":
            status = "not_applicable"
        else:
            applicable, violated, values = _judge(policy, payload, facts)
            if not applicable:
                status = "not_applicable"
            elif violated:
                status, text = "fail", render_evidence(values, policy.id, lang)
            else:
                status = "pass"
        fid = finding_id(policy.id, "api", target["ref"])
        out.append({"policy_id": policy.id, "name": item["name"], "category": policy.category, "severity": policy.severity,
                    "status": status, "evidence": text, "finding_id": fid if status == "fail" and fid in stored else None})
    order = {"fail": 0, "pass": 1, "not_applicable": 2, "disabled": 3, "needs_data": 4}
    out.sort(key=lambda c: (order[c["status"]], SEVERITY_ORDER.index(c["severity"]), c["policy_id"]))
    passed = sum(1 for c in out if c["status"] == "pass")
    return {"api": {k: target[k] for k in ("ref", "method", "path", "label")}, "passed": passed,
            "total": passed + sum(1 for c in out if c["status"] == "fail"), "items": out}


# ---- Policies: storage (ops.policies holds the changes to the built-in policies) -------------------------------


def _policy_of(entry: CatalogEntry, text: str) -> Policy:
    """The runnable policy of a catalog entry from its current YAML (built-in or the stored change)."""
    if entry.format == "akto":
        t = akto_adapter.analyze(entry.template.file, text) if text != entry.yaml else entry.template
        category = akto_category(t)
        return Policy(id=entry.id, name=entry.name, severity=str(t.info.get("severity", "low")).lower(),
                      category=category, owasp=OWASP_BY_CATEGORY[category], target="api", scope={}, assert_={},
                      template=t)
    return parse_policy(text, info_only=entry.availability != "ready")


def list_policies(conn: psycopg.Connection, lang: str = "en") -> list[dict[str, Any]]:
    """Every catalog policy (SADE, then Akto) with its stored change. Only ready policies can be on."""
    stored = {r["id"]: r for r in conn.execute("SELECT id, enabled, yaml FROM ops.policies").fetchall()}
    return catalog_items(stored, lang)


def catalog_items(stored: dict[str, dict[str, Any]], lang: str = "en") -> list[dict[str, Any]]:
    """list_policies without the database: `stored` maps a policy id to its ops.policies row."""
    items = []
    for policy_id, entry in CATALOG.items():
        ready = entry.availability == "ready"
        row = (stored.get(policy_id) or {}) if ready else {}
        text = row.get("yaml") or entry.yaml
        policy = _policy_of(entry, text)
        items.append({"id": policy_id, "name": entry.name_in(lang), "severity": policy.severity,
                      "category": policy.category,
                      "enabled": row.get("enabled", entry.default_enabled) if ready else False,
                      "builtin": True, "yaml": text, "availability": entry.availability,
                      "data_needed": entry.data_needed_in(lang), "akto_ref": entry.akto_ref, "owasp": policy.owasp,
                      **entry.texts(lang), "format": entry.format, "unsupported_reason": entry.unsupported_reason_in(lang),
                      "modified": text != entry.yaml, "default_yaml": entry.yaml,
                      "default_enabled": entry.default_enabled and ready, "off_reason": entry.off_reason_in(lang),
                      "policy": policy})
    return items


# Fields people may change in a built-in policy. id, name, category, owasp and target identify it: findings, the
# screen groups and the OWASP table depend on them.
_SADE_EDITABLE = ("severity", "scope", "assert")
_AKTO_EDITABLE = ("info.severity", "api_selection_filters", "validate")


def _changed_identity_sade(original: Policy, new: Policy) -> list[str]:
    return [name for name, a, b in (("id", original.id, new.id), ("info.name", original.name, new.name),
                                    ("info.category", original.category, new.category),
                                    ("info.owasp", original.owasp, new.owasp), ("target", original.target, new.target))
            if a != b]


def _changed_identity_akto(original: dict, new: dict) -> list[str]:
    changed = []
    for key in sorted(set(original) | set(new)):
        if key in ("api_selection_filters", "validate"):
            continue
        if key == "info":
            a = {k: v for k, v in (original.get("info") or {}).items() if k != "severity"}
            b = {k: v for k, v in (new.get("info") or {}).items() if k != "severity"} if isinstance(new.get("info"), dict) else None
            changed += [f"info.{k}" for k in sorted(set(a) | set(b or {})) if (b or {}).get(k) != a.get(k)] or ([] if b is not None else ["info"])
        elif original.get(key) != new.get(key):
            changed.append(key)
    return changed


def check_builtin_change(entry: CatalogEntry, text: str) -> Policy:
    """Parse a new YAML for a built-in policy; PolicyInvalid when it is invalid or changes an identity field."""
    if entry.format == "akto":
        try:
            compose_bounded(text)
            new_doc = yaml.safe_load(text)
        except yaml.YAMLError as e:
            mark = getattr(e, "problem_mark", None)
            raise PolicyInvalid([{"line": mark.line + 1 if mark else None, "msg": f"YAML: {getattr(e, 'problem', None) or e}"}]) from None
        if not isinstance(new_doc, dict):
            raise PolicyInvalid([{"line": 1, "msg": "an Akto template is a mapping"}])
        changed = _changed_identity_akto(entry.template.doc, new_doc)
        if changed:
            raise PolicyInvalid([{"line": None, "msg": f"{f} cannot change in a built-in policy; only "
                                  + ", ".join(_AKTO_EDITABLE) + " can"} for f in changed])
        if str((new_doc.get("info") or {}).get("severity", "")).lower() not in SEVERITY_ORDER:
            raise PolicyInvalid([{"line": None, "msg": "info.severity: one of " + ", ".join(s.upper() for s in SEVERITY_ORDER)}])
        policy = _policy_of(entry, text)
        if policy.template.availability != "ready":
            raise PolicyInvalid([{"line": None, "msg": "the changed template cannot run: "
                                  + (policy.template.unsupported or "needs " + ", ".join(policy.template.data_needed))}])
        return policy
    new = parse_policy(text)
    changed = _changed_identity_sade(parse_policy(entry.yaml), new)
    if changed:
        raise PolicyInvalid([{"line": None, "msg": f"{f} cannot change in a built-in policy; only "
                              + ", ".join(_SADE_EDITABLE) + " can"} for f in changed])
    return new


def update_policy(conn: psycopg.Connection, policy_id: str, enabled: bool | None, text: str | None,
                  lang: str = "en") -> dict[str, Any]:
    """Raises LookupError for an unknown id, PolicyInvalid for bad YAML, a changed identity field, or a change to
    a policy that cannot run (needs_data, unsupported). The change is stored in ops.policies; the built-in YAML
    is never edited. Sending the built-in YAML (default_yaml) back removes the stored YAML."""
    entry = CATALOG.get(policy_id)
    if entry is None:
        raise LookupError(policy_id)
    if entry.availability != "ready" and (enabled or text is not None):
        reason = entry.unsupported_reason or "needs data SADE does not collect yet: " + ", ".join(entry.data_needed)
        raise PolicyInvalid([{"line": None, "msg": f"{policy_id} cannot run: {reason}"}])
    if text is not None and text != entry.yaml:
        check_builtin_change(entry, text)
    current = next(p for p in list_policies(conn) if p["id"] == policy_id)
    if entry.availability == "ready":
        new_text = current["yaml"] if text is None else text
        conn.execute(
            "INSERT INTO ops.policies (id, enabled, yaml) VALUES (%s, %s, %s)"
            " ON CONFLICT (id) DO UPDATE SET enabled = EXCLUDED.enabled, yaml = EXCLUDED.yaml, updated_at = now()",
            (policy_id, current["enabled"] if enabled is None else enabled,
             None if new_text == entry.yaml else new_text),
        )
    return next(p for p in list_policies(conn, lang) if p["id"] == policy_id)


def runnable(items: list[dict[str, Any]]) -> list[Policy]:
    return [p["policy"] for p in items if p["enabled"] and p["availability"] == "ready"]


# ---- Findings: ops.findings ------------------------------------------------------------------------------------

STALE_AFTER_SECONDS = 300
FINDING_STATUSES = ("open", "acknowledged", "resolved")
FINDING_SORTS = ("severity", "first_seen", "last_seen", "category")
_COLUMNS = ("id, policy_id, policy_name, category, owasp, severity, target_kind, target_ref, method, path, label,"
            " evidence, response_codes, first_seen, last_seen, status, status_changed_at")
_READ = _COLUMNS + ", resolution, reopen_count"
# Auto close is skipped when it would close more than this share of the open findings, and at least
# AUTO_CLOSE_MIN of them: a failed analysis or a mapping error looks like many APIs vanishing at once.
AUTO_CLOSE_MAX_SHARE = 0.5
AUTO_CLOSE_MIN = 5
log = logging.getLogger("sade_backend.policies")


def policies_digest(policies: list[Policy]) -> str:
    """Changes when a policy is turned on or off or its YAML changes, so the next read evaluates again."""
    doc = [[p.id, p.severity, p.category, p.target, p.scope, p.assert_,
            hashlib.sha256(p.template.text.encode()).hexdigest() if p.template is not None else None] for p in policies]
    return hashlib.sha256(json.dumps(doc, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def run_policies(conn: psycopg.Connection, run, items: list[dict[str, Any]], inventory_flow) -> dict[str, Any]:
    """Evaluate the enabled policies on `run` and store the result in ops.findings. Caller owns the transaction.

    New finding: first_seen = last_seen = now, status open. Found again: last_seen = now and the evidence, codes and
    labels are updated; first_seen stays. A resolved finding found again opens again (reopen_count + 1, also when it
    was resolved by hand). An open or acknowledged finding of an enabled policy that is not found any more is
    resolved: target_removed when its API or flow edge is not in the run, else no_longer_detected (see
    auto_close_plan for when this is skipped). Findings of policies turned off are left as they are.
    One evaluation at a time (advisory lock).
    """
    conn.execute("SELECT pg_advisory_xact_lock(730202)")
    policies = runnable(items)
    now = conn.execute("SELECT now() AS t").fetchone()["t"]
    inventory, flow = inventory_flow(run) if run else ([], None)
    found = evaluate(policies, inventory, flow) if run else []
    found_ids = [f["id"] for f in found]
    reopened = conn.execute("SELECT count(*) AS n FROM ops.findings WHERE id = ANY(%s) AND status = 'resolved'",
                            (found_ids,)).fetchone()["n"]
    for f in found:
        t = f["target"]
        conn.execute(
            f"INSERT INTO ops.findings ({_COLUMNS}) VALUES"
            " (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'open', NULL)"
            " ON CONFLICT (id) DO UPDATE SET policy_name = EXCLUDED.policy_name, category = EXCLUDED.category,"
            " owasp = EXCLUDED.owasp, severity = EXCLUDED.severity, method = EXCLUDED.method, path = EXCLUDED.path,"
            " label = EXCLUDED.label, evidence = EXCLUDED.evidence, response_codes = EXCLUDED.response_codes,"
            " last_seen = EXCLUDED.last_seen,"
            " status = CASE WHEN ops.findings.status = 'resolved' THEN 'open' ELSE ops.findings.status END,"
            " status_changed_at = CASE WHEN ops.findings.status = 'resolved' THEN EXCLUDED.last_seen"
            "   ELSE ops.findings.status_changed_at END,"
            " resolution = CASE WHEN ops.findings.status = 'resolved' THEN NULL ELSE ops.findings.resolution END,"
            " reopen_count = ops.findings.reopen_count + (ops.findings.status = 'resolved')::int,"
            " reopened_at = CASE WHEN ops.findings.status = 'resolved' THEN EXCLUDED.last_seen"
            "   ELSE ops.findings.reopened_at END",
            (f["id"], f["policy_id"], f["policy_name"], f["category"], f["owasp"], f["severity"], t["kind"], t["ref"],
             t["method"], t["path"], t["label"], f["evidence"], f["response_codes"], now, now),
        )
    open_rows = conn.execute(
        "SELECT id, target_kind, target_ref FROM ops.findings WHERE status IN ('open', 'acknowledged')"
        " AND policy_id = ANY(%s) AND NOT (id = ANY(%s))", ([p.id for p in policies], found_ids)).fetchall()
    open_total = conn.execute(
        "SELECT count(*) AS n FROM ops.findings WHERE status IN ('open', 'acknowledged') AND policy_id = ANY(%s)",
        ([p.id for p in policies],)).fetchone()["n"]
    closes, skipped = auto_close_plan(open_rows, open_total, run, inventory, flow)
    if skipped:
        log.warning("auto close skipped: %s", skipped)
    for finding_id_, resolution in closes:
        conn.execute("UPDATE ops.findings SET status = 'resolved', status_changed_at = %s, resolution = %s WHERE id = %s",
                     (now, resolution, finding_id_))
    conn.execute(
        "INSERT INTO ops.policy_evaluation (id, run_at, result_run_id, policies_digest, findings) VALUES (1, %s, %s, %s, %s)"
        " ON CONFLICT (id) DO UPDATE SET run_at = EXCLUDED.run_at, result_run_id = EXCLUDED.result_run_id,"
        " policies_digest = EXCLUDED.policies_digest, findings = EXCLUDED.findings",
        (now, run.run_id if run else None, policies_digest(policies), len(found)),
    )
    return {"run_at": now, "policies": len(policies), "findings": len(found), "auto_closed": len(closes),
            "reopened": reopened, "auto_close_skipped": skipped}


def auto_close_plan(open_rows: list[dict[str, Any]], open_total: int, run, inventory: list[dict[str, Any]],
                    flow: dict[str, Any] | None) -> tuple[list[tuple[str, str]], str | None]:
    """(finding id, resolution) to resolve, or a reason to resolve none of them.

    open_rows: open or acknowledged findings of enabled policies this evaluation did not find. Nothing is closed
    without analysis input (no run, or a run with no API and no flow edge), so data missing for a while does not
    close everything; nor when more than half of the open findings (and at least AUTO_CLOSE_MIN) would close."""
    if not open_rows:
        return [], None
    edges = {e.get("id") for e in (flow or {}).get("edges") or []}
    if run is None or (not inventory and not edges):
        return [], "no analysis input (no completed run, or a run without APIs and flow edges)"
    if len(open_rows) >= AUTO_CLOSE_MIN and len(open_rows) > AUTO_CLOSE_MAX_SHARE * open_total:
        return [], (f"{len(open_rows)} of {open_total} open findings would close at once; check the analysis and "
                    "mapping before trusting this run")
    refs = {api_refs.encode(p.get("sade.api_key", "")) for p in inventory}
    present = lambda r: r["target_ref"] in (refs if r["target_kind"] == "api" else edges)  # noqa: E731
    return [(r["id"], "no_longer_detected" if present(r) else "target_removed") for r in open_rows], None


def is_stale(conn: psycopg.Connection, run, items: list[dict[str, Any]]) -> bool:
    """True when nothing was evaluated yet, a newer result run exists, a policy changed, or the last evaluation is
    older than STALE_AFTER_SECONDS."""
    state = conn.execute("SELECT run_at, result_run_id, policies_digest, now() - run_at > make_interval(secs => %s) AS old"
                         " FROM ops.policy_evaluation WHERE id = 1", (STALE_AFTER_SECONDS,)).fetchone()
    if state is None:
        return True
    return (state["old"] or state["result_run_id"] != (run.run_id if run else None)
            or state["policies_digest"] != policies_digest(runnable(items)))


def _finding_row(r: dict[str, Any], lang: str = "en") -> dict[str, Any]:
    entry = CATALOG.get(r["policy_id"])
    return {"id": r["id"], "policy_id": r["policy_id"],
            "policy_name": entry.name_in(lang) if entry else r["policy_name"], "category": r["category"],
            "owasp": r["owasp"], "severity": r["severity"],
            "target": {"kind": r["target_kind"], "ref": r["target_ref"], "label": r["label"], "method": r["method"],
                       "path": r["path"]},
            "evidence": render_evidence(r["evidence"], r["policy_id"], lang),
            "response_codes": list(r["response_codes"] or []), "first_seen": r["first_seen"],
            "last_seen": r["last_seen"], "status": r["status"], "status_changed_at": r["status_changed_at"],
            "resolution": r["resolution"], "reopen_count": r["reopen_count"],
            "policy": entry.texts(lang) if entry else None}


@dataclass(frozen=True)
class FindingQuery:
    q: str | None = None
    status: tuple[str, ...] = ()
    category: tuple[str, ...] = ()
    severity: tuple[str, ...] = ()
    policy: tuple[str, ...] = ()
    sort: str = "severity"
    order: str = "desc"

    def as_dict(self) -> dict[str, Any]:
        return {k: list(v) if isinstance(v, tuple) else v for k, v in self.__dict__.items()}


_RANK = "array_position(ARRAY['info','low','medium','high','critical'], severity)"


def _where(query: FindingQuery, policy_ids: list[str]) -> tuple[str, list[Any]]:
    """Findings of the policies that are on now; a policy turned off hides its findings (they stay stored)."""
    where, params = ["policy_id = ANY(%s)"], [policy_ids]
    for column in ("status", "category", "severity", "policy"):
        values = getattr(query, column)
        if values:
            where.append(f"{'policy_id' if column == 'policy' else column} = ANY(%s)")
            params.append(list(values))
    if query.q:
        like = "%" + query.q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(label ILIKE %s OR path ILIKE %s OR policy_name ILIKE %s OR evidence ILIKE %s)")
        params += [like] * 4
    return " AND ".join(where), params


def list_findings(conn: psycopg.Connection, query: FindingQuery, policy_ids: list[str], limit: int,
                  offset: int, lang: str = "en") -> tuple[list[dict[str, Any]], int, dict[str, int]]:
    """One page, the total and the counts per severity, all with the filters applied."""
    where, params = _where(query, policy_ids)
    direction = "DESC" if query.order == "desc" else "ASC"
    primary = {"severity": f"{_RANK} {direction}", "first_seen": f"first_seen {direction}",
               "last_seen": f"last_seen {direction}", "category": f"category {direction}"}[query.sort]
    order = f"{primary}, {_RANK} DESC, first_seen DESC, id"
    rows = conn.execute(f"SELECT {_READ} FROM ops.findings WHERE {where} ORDER BY {order} LIMIT %s OFFSET %s",
                        [*params, limit, offset]).fetchall()
    counts = dict.fromkeys(SEVERITY_ORDER, 0)
    for r in conn.execute(f"SELECT severity, count(*) AS n FROM ops.findings WHERE {where} GROUP BY severity", params):
        counts[r["severity"]] = r["n"]
    return [_finding_row(r, lang) for r in rows], sum(counts.values()), counts


def get_finding(conn: psycopg.Connection, finding_id_: str, lang: str = "en") -> dict[str, Any] | None:
    row = conn.execute(f"SELECT {_READ} FROM ops.findings WHERE id = %s", (finding_id_,)).fetchone()
    return _finding_row(row, lang) if row else None


def set_status(conn: psycopg.Connection, finding_id_: str, status: str, lang: str = "en") -> dict[str, Any] | None:
    conn.execute("UPDATE ops.findings SET status = %s, status_changed_at = now(),"
                 " resolution = CASE WHEN %s = 'resolved' THEN 'manual' END WHERE id = %s AND status <> %s",
                 (status, status, finding_id_, status))
    return get_finding(conn, finding_id_, lang)


# ---- Overview: policy summary ---------------------------------------------------------------------------------

MAX_DAYS = 366


def summary(findings: list[dict[str, Any]], inventory: list[dict[str, Any]], start: datetime, end: datetime,
            items: list[dict[str, Any]], lang: str = "en") -> dict[str, Any]:
    """GET /overview/policy-summary from stored findings (already filtered by severity and enabled policies).

    open = status open or acknowledged; closed = resolved. Days are whole UTC dates from `from` to `to`. A day's open set is rebuilt from first_seen and, for a
    resolved finding, status_changed_at (a finding resolved and opened again counts by its current status only).
    compliant_apis per day = today's API count - that day's non-compliant APIs: past API counts are not kept.
    """
    refs = {api_refs.encode(p.get("sade.api_key", "")) for p in inventory}
    total = len(refs)
    days = [(start.date() + timedelta(days=i)) for i in range((end.date() - start.date()).days + 1)][-MAX_DAYS:]

    def closed_at(f):
        return f["status_changed_at"] if f["status"] == "resolved" else None

    def open_at(f, t):
        c = closed_at(f)
        return f["first_seen"] <= t and (c is None or c > t)

    open_now = [f for f in findings if f["status"] != "resolved"]
    bad_now = {f["target_ref"] for f in open_now if f["target_kind"] == "api" and f["target_ref"] in refs}
    compliant = total - len(bad_now)
    has_data = bool(findings) or total > 0
    series_days = days if has_data else []
    non_compliant, open_series, closed_series, compliant_series, day_rows = [], [], [], [], []
    for day in series_days:
        day_start = datetime.combine(day, datetime.min.time(), timezone.utc)
        t = day_start + timedelta(days=1) - timedelta(microseconds=1)
        opened = [f for f in findings if open_at(f, t)]
        bad = len({f["target_ref"] for f in opened if f["target_kind"] == "api" and f["target_ref"] in refs})
        non_compliant.append(bad)
        compliant_series.append(total - bad)
        open_series.append(len(opened))
        day_detected = sum(1 for f in findings if day_start <= f["first_seen"] <= t)
        day_closed = sum(1 for f in findings if closed_at(f) is not None and day_start <= closed_at(f) <= t)
        closed_series.append(day_closed)
        day_rows.append({"date": day.isoformat(), "detected": day_detected, "closed": day_closed})

    # Totals are the sums of the day rows (whole UTC days of the range), so they match the chart.
    detected = sum(r["detected"] for r in day_rows)
    closed = sum(r["closed"] for r in day_rows)

    owasp_by_category: dict[str, set] = {}
    for item in items:
        owasp_by_category.setdefault(item["category"], set()).add(item["owasp"])
    rows: dict[str, dict[str, int]] = {}
    for f in open_now:
        if f["severity"] in ("critical", "high", "medium", "low"):
            counts = rows.setdefault(f["category"], dict.fromkeys(("critical", "high", "medium", "low"), 0))
            counts[f["severity"]] += 1
    by_category = []
    for key, counts in sorted(rows.items(), key=lambda kv: (-sum(kv[1].values()), kv[0])):
        owasps = owasp_by_category.get(key, set()) - {None}
        label = (KO["categories"].get(key) if lang == "ko" else None) or CATEGORY_LABELS.get(key, key)
        by_category.append({"key": key, "label": label,
                            "owasp": next(iter(owasps)) if len(owasps) == 1 else None,
                            "counts": counts, "total": sum(counts.values())})

    types: dict[str, int] = {}
    for p in inventory:
        for label in set(p.get("sade.sensitive_labels") or []):
            types[label] = types.get(label, 0) + 1
    datatypes = [{"type": t, "apis": n} for t, n in sorted(types.items(), key=lambda kv: (-kv[1], kv[0]))[:10]]

    return {
        "from": start, "to": end, "days": [d.isoformat() for d in series_days],
        "score": {"compliant": compliant, "total": total, "percent": round(compliant * 100 / total) if total else None},
        "kpis": {"non_compliant_apis": {"value": len(bad_now), "series": non_compliant},
                 "open_findings": {"value": len(open_now), "series": open_series},
                 "compliant_apis": {"value": compliant, "series": compliant_series},
                 "closed_findings": {"value": closed, "series": closed_series}},
        "by_category": by_category,
        **by_owasp(open_now, items, lang),
        "detected_vs_closed": {"detected": detected, "closed": closed, "series": day_rows},
        "datatypes": datatypes,
    }


def by_owasp(open_findings: list[dict[str, Any]], items: list[dict[str, Any]], lang: str = "en") -> dict[str, Any]:
    """The 10 OWASP API Top 10 rows, always all of them in order, and `unmapped` for policies without one.

    policies: built-in policies mapped to the item (needs_data ones included; 0 = SADE checks nothing there).
    counts: open findings by severity (info is left out of the columns and of total).
    """
    owasp_of = {item["id"]: item["owasp"] for item in items}
    policies: dict[str | None, int] = {}
    for item in items:
        policies[item["owasp"]] = policies.get(item["owasp"], 0) + 1
    counts: dict[str | None, dict[str, int]] = {}
    for f in open_findings:
        if f["severity"] in ("critical", "high", "medium", "low"):
            key = owasp_of.get(f["policy_id"], f.get("owasp"))
            row = counts.setdefault(key, dict.fromkeys(("critical", "high", "medium", "low"), 0))
            row[f["severity"]] += 1

    def row(key):
        c = counts.get(key, dict.fromkeys(("critical", "high", "medium", "low"), 0))
        return {"policies": policies.get(key, 0), "counts": c, "total": sum(c.values())}

    titles = KO["owasp_titles"] if lang == "ko" else {}
    return {"by_owasp": [{"owasp": key, "title": titles.get(key, title), **row(key)} for key, title in OWASP_TOP10],
            "unmapped": row(None)}


def summary_findings(conn: psycopg.Connection, policy_ids: list[str], severities: list[str]) -> list[dict[str, Any]]:
    return conn.execute(
        "SELECT policy_id, owasp, target_kind, target_ref, category, severity, status, first_seen, status_changed_at"
        " FROM ops.findings"
        " WHERE policy_id = ANY(%s) AND severity = ANY(%s)", (policy_ids, severities)).fetchall()


# ---- Overview: top APIs, traffic by access scope -------------------------------------------------------------


def top_apis(inventory: list[dict[str, Any]], open_by_ref: dict[str, int], by: str, limit: int) -> list[dict[str, Any]]:
    """Most called or most failing APIs, from the per-API counts log analysis already matched (sade.usage).
    by=errors leaves out APIs without a 5xx."""
    rows = []
    for p in inventory:
        usage = p.get("sade.usage") or {}
        calls = int(usage.get("calls") or 0)
        counts = {str(k): v for k, v in (usage.get("status_counts") or {}).items() if isinstance(v, int)}
        errors = sum(n for k, n in counts.items() if k.startswith("5"))
        if calls == 0 or (by == "errors" and errors == 0):
            continue
        ref = api_refs.encode(p.get("sade.api_key", ""))
        exposure = p.get("sade.exposure")
        rows.append({"api_ref": ref, "method": p.get("http.request.method"), "path": p.get("sade.path_template"),
                     "service": p.get("sade.service"), "calls": calls, "errors_5xx": errors,
                     "error_rate": round(errors / calls, 4),
                     "exposure": exposure if exposure in ("public", "partner", "internal") else None,
                     "open_findings": open_by_ref.get(ref, 0)})
    key = (lambda r: (-r["errors_5xx"], -r["calls"], r["api_ref"])) if by == "errors" else \
        (lambda r: (-r["calls"], -r["errors_5xx"], r["api_ref"]))
    return sorted(rows, key=key)[:limit]


def usage_window(inventory: list[dict[str, Any]]) -> tuple[Any, Any]:
    """First and last call the per-API counts cover (sade.usage first_seen, last_seen)."""
    firsts = [u.get("first_seen") for u in ((p.get("sade.usage") or {}) for p in inventory) if u.get("first_seen")]
    lasts = [u.get("last_seen") for u in ((p.get("sade.usage") or {}) for p in inventory) if u.get("last_seen")]
    return (min(firsts) if firsts else None), (max(lasts) if lasts else None)


def percents(values: list[int]) -> list[int]:
    """Whole percents that add up to 100 (largest remainder); all zeros when the total is 0."""
    total = sum(values)
    if total == 0:
        return [0] * len(values)
    raw = [v * 100 / total for v in values]
    out = [int(r) for r in raw]
    for i in sorted(range(len(raw)), key=lambda i: raw[i] - out[i], reverse=True)[:100 - sum(out)]:
        out[i] += 1
    return out


def traffic_by_scope(ip_calls: list[tuple[str, int]], settings: dict[str, Any], top: int = 5) -> dict[str, Any]:
    """Calls per access scope from (client IP, calls) pairs, judged like POST /settings/scope/test (the Mapper's
    exposure rule: partner first, then internal, else public). Every pair counts toward the totals."""
    internal_cidrs = list(settings.get("internal_networks") or DEFAULT_INTERNAL)
    partners = [(p["cidr"], p.get("name")) for p in settings.get("partner_ips") or [] if p.get("cidr")]
    internal, partner = _networks(internal_cidrs), _networks([c for c, _ in partners])
    per_scope = {"public": 0, "partner": 0, "internal": 0}
    clients = []
    for ip, calls in ip_calls:
        scope = classify([ip], internal, partner)
        if scope == "unknown":
            continue
        per_scope[scope] += calls
        name = None
        if scope == "partner":
            parsed = _ip(ip)
            name = next((n for c, n in partners if _in(parsed, _networks([c]))), None)
        clients.append({"ip": ip, "scope": scope, "calls": calls, "partner_name": name})
    order = ("public", "partner", "internal")
    pct = percents([per_scope[s] for s in order])
    clients.sort(key=lambda c: (-c["calls"], c["ip"]))
    return {"total_calls": sum(per_scope.values()),
            "scopes": [{"scope": s, "calls": per_scope[s], "percent": p} for s, p in zip(order, pct)],
            "top_clients": clients[:top]}


# ---- Overview timeline ----------------------------------------------------------------------------------------

BUCKETS = {"minute": 60, "hour": 3600, "day": 86400}
MAX_BUCKETS = 2000


def bucket_seconds(bucket: str, span_seconds: float) -> int:
    """auto: minute up to 3 hours, hour up to 7 days, else day."""
    if bucket != "auto":
        return BUCKETS[bucket]
    if span_seconds <= 3 * 3600:
        return 60
    if span_seconds <= 7 * 86400:
        return 3600
    return 86400
