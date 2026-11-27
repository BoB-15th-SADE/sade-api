"""Rules for assigning unnamed received requests to services on the next log analysis."""
import ipaddress
import os
import re

TABLE = """CREATE TABLE IF NOT EXISTS ops.log_service_name_rule (
    position integer PRIMARY KEY, kind text NOT NULL CHECK (kind IN ('host', 'ip_range', 'path_prefix')),
    pattern text NOT NULL, service text NOT NULL, UNIQUE (kind, pattern))"""
MAX_RULES = int(os.environ.get("SADE_SERVICE_NAME_RULE_LIMIT", "100"))
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}\Z")
PATH = re.compile(r"/[A-Za-z0-9/_-]{0,199}\Z")


class RuleError(ValueError):
    pass


def validate(value: object) -> list[dict[str, str]]:
    if not isinstance(value, list) or len(value) > MAX_RULES:
        raise RuleError(f"Expected at most {MAX_RULES} service-name rules.")
    out = []
    seen = set()
    for item in value:
        if not isinstance(item, dict):
            raise RuleError("Each rule must be an object.")
        kind, pattern, service = item.get("kind"), item.get("pattern"), item.get("service")
        if not all(isinstance(v, str) for v in (kind, pattern, service)):
            raise RuleError("Each rule needs kind, pattern and service.")
        pattern, service = pattern.strip(), service.strip()
        if not NAME.fullmatch(service):
            raise RuleError("Use a service name of 1–80 letters, numbers, dots, underscores or hyphens.")
        if kind == "host" and not NAME.fullmatch(pattern):
            raise RuleError("Host must be a server name without spaces or wildcards.")
        if kind == "ip_range":
            try:
                pattern = str(ipaddress.ip_network(pattern, strict=True))
            except ValueError as exc:
                raise RuleError("IP range must be a CIDR network such as 10.0.0.0/24.") from exc
        if kind == "path_prefix":
            pattern = pattern.rstrip("/") or "/"
        if kind == "path_prefix" and (not PATH.fullmatch(pattern) or "//" in pattern):
            raise RuleError("Request address must start with / and contain no query, wildcard or empty segment.")
        if kind not in {"host", "ip_range", "path_prefix"}:
            raise RuleError("Rule kind must be host, ip_range or path_prefix.")
        if (kind, pattern) in seen:
            raise RuleError("The same match is listed twice.")
        seen.add((kind, pattern))
        out.append({"kind": kind, "pattern": pattern, "service": service})
    return out


def load(conn) -> list[dict[str, str]]:
    conn.execute(TABLE)
    rows = conn.execute("SELECT kind, pattern, service FROM ops.log_service_name_rule ORDER BY position").fetchall()
    return [{"kind": kind, "pattern": pattern, "service": service} for kind, pattern, service in rows]


def save(conn, value: object) -> list[dict[str, str]]:
    rules = validate(value)
    conn.execute(TABLE)
    conn.execute("SELECT pg_advisory_xact_lock(121102)")
    conn.execute("DELETE FROM ops.log_service_name_rule")
    for i, rule in enumerate(rules):
        conn.execute("INSERT INTO ops.log_service_name_rule (position, kind, pattern, service) VALUES (%s, %s, %s, %s)",
                     (i, rule["kind"], rule["pattern"], rule["service"]))
    return rules
