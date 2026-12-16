"""CSV column → SADE field rules, and the vector transform generated from them."""
import hashlib
import ipaddress
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from sade_backend.services import log_detection

# Field names are the stored log schema (deploy/vector/transforms/normalize.yaml). `description` is shown on the mapping screen;
# `needs` says what stays empty without the field. Groups say what a field is for: required (the API list), host
# (placing services on hosts), flow (calls between services); those three are asked for before sending, with a
# warning only. class, detail and body are optional.
FIELDS = [
    {"name": "@timestamp", "description": "Time of the request", "group": "required", "needs": "first_seen, last_seen and the window use the upload time"},
    {"name": "service.name", "description": "Service that handled the request", "group": "required", "needs": "APIs and flows have no service"},
    {"name": "http.request.method", "description": "HTTP method (e.g. GET, POST)", "group": "required", "needs": "the API list can be empty"},
    {"name": "url.path", "description": "Request path without host or query string", "group": "required", "needs": "the API list can be empty"},
    {"name": "host.name", "description": "Server or container that wrote the log", "group": "host", "needs": "services have no host"},
    {"name": "client.ip", "description": "IP address of the caller", "group": "flow", "needs": "client IPs are missing from Flows"},
    {"name": "network.forwarded_ip", "description": "Original client IP passed on by a proxy (X-Forwarded-For)", "group": "flow", "needs": "forwarded client IPs are missing from Flows"},
    {"name": "network.direction", "description": "Request direction (inbound: received, outbound: sent by the service)", "group": "flow", "needs": "calls between services need trace IDs instead"},
    {"name": "destination.address", "description": "Destination of an outbound call (host or service)", "group": "flow", "needs": "calls to other services, databases and external hosts are missing"},
    {"name": "trace.id", "description": "ID shared by every step of one request", "group": "flow", "needs": "calls can be found only from direction and destination"},
    {"name": "span.id", "description": "ID of this step within the trace", "group": "flow", "needs": "calls can be found only from direction and destination"},
    {"name": "parent.id", "description": "Span ID of the step that called this one", "group": "flow", "needs": "calls can be found only from direction and destination"},
    {"name": "event.category", "description": "Log category (e.g. web, database)", "group": "class", "needs": ""},
    {"name": "service.type", "description": "Role of the service (e.g. gateway)", "group": "class", "needs": "gateway logs are recognized only by having a destination"},
    {"name": "http.response.status_code", "description": "HTTP response code (e.g. 200, 404)", "group": "required", "needs": "paths that only got 404 (scanners) are listed as Shadow APIs"},
    {"name": "http.route", "description": "Route template set by the server (e.g. /items/{id})", "group": "detail", "needs": "build route observations are unavailable"},
    {"name": "service.version", "description": "Deployment version emitted by the service", "group": "detail", "needs": "logs cannot be matched to a build capture"},
    {"name": "deployment.environment.name", "description": "Deployment environment emitted by the service", "group": "detail", "needs": "logs cannot be matched to a build capture"},
    {"name": "http.request.id", "description": "Request ID set by the app or proxy", "group": "detail", "needs": "the same request in two logs is matched by trace IDs only"},
    {"name": "destination.port", "description": "Destination port (identifies database calls)", "group": "detail", "needs": "database calls are recognized by name only"},
    {"name": "http.request.body.content", "description": "Request body (masked before storage)", "group": "body", "needs": ""},
    {"name": "http.response.body.content", "description": "Response body (masked before storage)", "group": "body", "needs": ""},
]
FIELD_NAMES = [f["name"] for f in FIELDS]
ACCESS_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
ACCESS_PARAMS = ("access_environment", "access_role", "access_source_ip_column", "access_target_service",
                 "access_upstream_status_column", "access_verified_forwarded")


def csv_access_context(params, columns: list[str]) -> tuple[dict | None, str | None]:
    """Explicit upload provenance; absent selection never upgrades CSV to access evidence."""
    values = {key: params.get(key) for key in ACCESS_PARAMS}
    if not any(values.values()):
        return None, None
    environment, role = values["access_environment"], values["access_role"]
    source = values["access_source_ip_column"]
    if not isinstance(environment, str) or not ACCESS_NAME.fullmatch(environment):
        return None, "Choose an environment (lowercase letters, numbers, dots, hyphens or underscores)."
    if role not in ("gateway", "app"):
        return None, "Choose the access log role: gateway or app."
    if source not in columns:
        return None, "Choose a client IP column from this file."
    forwarded = any(marker in re.sub(r"[^a-z0-9]", "", source.lower())
                    for marker in ("forwarded", "header", "xff", "xrealip"))
    if forwarded and (role != "gateway" or values["access_verified_forwarded"] != "true"):
        return None, "A forwarded IP needs a gateway log and confirmation that the gateway validates and rewrites this header."
    if not forwarded and values["access_verified_forwarded"]:
        return None, "Forwarded header confirmation is only for a forwarded IP column."
    context = {"environment": environment, "role": role, "source_ip_column": source}
    if forwarded:
        context["verified_forwarded"] = True
    if role == "gateway":
        target, status = values["access_target_service"], values["access_upstream_status_column"]
        if not isinstance(target, str) or not ACCESS_NAME.fullmatch(target):
            return None, "Choose the single app service that this gateway file forwards to."
        if status not in columns:
            return None, "Choose the upstream response status column."
        context.update(target_service=target, upstream_status_column=status)
    elif values["access_target_service"] or values["access_upstream_status_column"]:
        return None, "App access logs do not use gateway target fields."
    return context, None
KINDS = {"column", "fixed", "url_path", "path_prefix", "join", "request_line"}
ONLY_FOR = {"path_prefix": "service.name", "join": "@timestamp"}
# "GET /orders/1 HTTP/1.1" in one column (nginx $request, many SIEM exports): first word is the method, second the path.
REQUEST_LINE = {"http.request.method": 0, "url.path": 1}
MAX_TEXT = 256
UNSAFE = re.compile(r"[\x00-\x1f\x7f]")

STREAM_SOURCES = {"syslog", "kafka"}
# Uploaded log line files (JSON lines such as Caddy's access log, nginx/Apache access log lines): read like a Kafka
# message, with one saved mapping (ops.log_mapping source "lines") that may also give a field a fixed value.
LINES = "lines"
STREAM_TRANSFORMS = {
    "syslog": Path("transforms") / "syslog_mapping.yaml",
    "kafka": Path("transforms") / "kafka_mapping.yaml",
}
# Key names suggested for syslog/Kafka messages and uploaded log lines (compared ignoring case), common camelCase
# names included. JSON access logs of proxies, read flattened (request.method is {"request": {"method": ...}}):
#   Caddy v2:      ts, request.method, request.uri, request.host, request.client_ip (2.7+, the client after
#                  trusted_proxies), request.remote_ip (2.5+), request.remote_addr ("ip:port", before 2.5), status
#   Traefik:       StartUTC, RequestMethod, RequestPath, RequestHost, ClientHost, DownstreamStatus
#   Istio (Envoy): start_time, method, path, authority, downstream_remote_address, response_code
# Forwarding headers in those logs (Caddy request.headers.X-Forwarded-For) are what the client sent: suggested only for
# uploaded lines, whose transform checks the direct peer first (lines_default_mapping).
DEFAULT_ALIASES = {
    "@timestamp": ["@timestamp", "timestamp", "time", "ts", "time_local", "datetime", "eventTime", "logTime"],
    "event.category": ["event.category", "category"],
    "service.name": ["service.name", "service", "service_name", "app", "application", "appName", "app_name", "serviceName",
                     "kubernetes.labels.app", "kubernetes.container.name", "kubernetes.container_name", "container.name",
                     "container_name"],
    "service.type": ["service.type", "service_type"],
    "network.direction": ["network.direction", "direction"],
    "trace.id": ["trace.id", "trace_id", "traceId", "traceid"],
    "span.id": ["span.id", "span_id", "spanId"],
    "parent.id": ["parent.id", "parent_id", "parentSpanId", "parent_span_id"],
    "http.request.id": ["http.request.id", "request_id", "requestId", "req_id", "req.id", "x_request_id", "xRequestId"],
    "destination.address": ["destination.address", "destination", "upstream", "upstream_addr", "dest"],
    "destination.port": ["destination.port", "destination_port", "upstream_port", "dest_port"],
    "http.request.method": ["http.request.method", "method", "request_method", "http_method", "httpMethod", "requestMethod"],
    "url.path": ["url.path", "url.original", "path", "uri", "request_uri", "url", "requestUri", "requestPath", "requestUrl"],
    "http.response.status_code": ["http.response.status_code", "status", "status_code", "response_status", "statusCode", "httpStatus", "responseCode"],
    "http.route": ["http.route", "http_route"],
    "service.version": ["service.version", "service_version"],
    "deployment.environment.name": ["deployment.environment.name", "deployment.environment", "deployment_environment"],
    "client.ip": ["client.ip", "client_ip", "remote_addr", "remote_ip", "ip", "remoteAddr", "clientIp", "remoteIp"],
    "network.forwarded_ip": ["network.forwarded_ip", "x_forwarded_for", "forwarded_for", "http_x_forwarded_for", "xForwardedFor"],
    "host.name": ["host.name", "hostname", "host", "podName", "pod", "instance", "host.hostname",
                  "kubernetes.pod.name", "kubernetes.pod_name", "agent.hostname"],
}

# Keys of reverse proxy access logs (Caddy, Traefik, Istio/Envoy), suggested for uploaded lines only: a saved
# Kafka or syslog source without a mapping keeps the keys it had (DEFAULT_ALIASES), so its service names and
# client addresses do not change after an upgrade.
PROXY_ALIASES = {
    "@timestamp": ["StartUTC", "start_time"],
    "http.request.method": ["request.method", "RequestMethod"],
    "url.path": ["request.uri", "RequestPath"],
    "http.response.status_code": ["DownstreamStatus", "response_code"],
    "client.ip": ["request.client_ip", "request.remote_ip", "request.remote_addr", "ClientHost", "downstream_remote_address"],
    "host.name": ["request.host", "RequestHost", "authority"],
}


class MappingError(ValueError):
    pass


def _text(value, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise MappingError(f"{what} is empty")
    if len(value) > MAX_TEXT or UNSAFE.search(value):
        raise MappingError(f"{what} is too long or has control characters")
    return value


def validate(mapping) -> dict:
    """Return a clean copy. Unknown fields, kinds and unsafe text are rejected."""
    if not isinstance(mapping, dict):
        raise MappingError("mapping must be an object")
    clean = {}
    for field, rule in mapping.items():
        if field not in FIELD_NAMES:
            raise MappingError(f"unknown field {field!r}")
        if rule is None:
            continue
        if not isinstance(rule, dict) or rule.get("kind") not in KINDS:
            raise MappingError(f"{field}: unknown rule")
        kind = rule["kind"]
        if kind in ONLY_FOR and ONLY_FOR[kind] != field:
            raise MappingError(f"{field}: {kind} is only for {ONLY_FOR[kind]}")
        if kind == "request_line" and field not in REQUEST_LINE:
            raise MappingError(f"{field}: request_line is only for http.request.method and url.path")
        if kind in ("column", "url_path", "request_line"):
            clean[field] = {"kind": kind, "column": _text(rule.get("column"), f"{field} column")}
        elif kind == "fixed":
            clean[field] = {"kind": kind, "value": _text(rule.get("value"), f"{field} value")}
        elif kind == "join":
            clean[field] = {"kind": kind, "column": _text(rule.get("column"), f"{field} column"),
                            "column2": _text(rule.get("column2"), f"{field} second column")}
        else:
            clean[field] = {"kind": kind}
    return clean


def identity() -> dict:
    """Default before anything is saved: each field reads the column with its own name."""
    return {name: {"kind": "column", "column": name} for name in FIELD_NAMES}


def vrl_string(value: str) -> str:
    # vector replaces $VAR and ${VAR} in config files with its environment (database password included); $$ is a literal $.
    # VRL reads {{ name }} inside a string as a template, so a column named "a{{ x }}" would stop the transform from
    # compiling (and vector from starting); \{ is a literal {. "}" is left alone: "\}" is not a valid VRL escape.
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "$$").replace("{", "\\{") + '"'


# Times as transforms/normalize reads them (the zone-less ones are read as UTC here: only whole days matter below).
TIME_FORMATS = ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S.%f", "%Y/%m/%d %H:%M:%S",
                "%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S")


def parse_time(value) -> float | None:
    """Epoch seconds of a log time, or None when it cannot be read."""
    s = str(value or "").strip()
    if not s:
        return None
    if re.fullmatch(r"\d{19}", s):  # OpenTelemetry timeUnixNano
        return int(s) / 1e9
    if re.fullmatch(r"\d{16}", s):  # microseconds
        return int(s) / 1e6
    if re.fullmatch(r"\d{13}(\.\d+)?", s):  # milliseconds; Caddy time_format unix_milli_float adds a fraction
        return float(s) / 1000
    if re.fullmatch(r"\d{10}(\.\d+)?", s):
        return float(s)
    # logback and log4j write the fraction after a comma: 2026-11-09 10:00:00,123
    s = re.sub(r"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}),(\d+)", r"\1.\2", s)
    try:
        t = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        t = None
        for fmt in TIME_FORMATS:
            try:
                t = datetime.strptime(s, fmt)
                break
            except ValueError:
                continue
    if t is None:
        return None
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp()


def _cutoff(days: int, now: float | None) -> float:
    return (now if now is not None else datetime.now(timezone.utc).timestamp()) - days * 86400


def _is_older(rule: dict | None, row: dict, cutoff: float) -> bool:
    if not rule:
        return False
    if rule["kind"] == "column":
        value = row.get(rule["column"])
    elif rule["kind"] == "join":
        value = f"{row.get(rule['column']) or ''} {row.get(rule['column2']) or ''}"
    elif rule["kind"] == "fixed":
        value = rule["value"]
    else:
        return False
    t = parse_time(value)
    return t is not None and t < cutoff


def _mapped_columns(mapping: dict | None) -> set[str] | None:
    """Columns a mapping reads; None when a fixed value fills every row (no row is empty)."""
    columns = set()
    for rule in (mapping or {}).values():
        if rule.get("kind") == "fixed" and str(rule.get("value", "")).strip():
            return None
        columns.update(c for c in (rule.get("column"), rule.get("column2")) if c)
    return columns


def _is_empty(columns: set[str] | None, row: dict) -> bool:
    return columns is not None and not any(str(row.get(c) or "").strip() for c in columns)


def count_older(rule: dict | None, rows: list[dict], days: int, now: float | None = None) -> int:
    """Rows whose @timestamp (by its mapping rule) is older than the log retention. Vector does not store them
    (transforms/normalize.yaml), so they are counted before sending to tell the person why they are missing."""
    cutoff = _cutoff(days, now)
    return sum(1 for row in rows if _is_older(rule, row, cutoff))


def count_empty(mapping: dict | None, rows: list[dict]) -> int:
    """Rows with no value in any mapped column. Vector drops them (`if length(compact(.)) <= 1 { abort }` in vrl), so
    they are neither stored nor equal to a stored log. A fixed value fills every row."""
    if not mapping:
        return 0
    columns = _mapped_columns(mapping)
    return sum(1 for row in rows if _is_empty(columns, row))


def count_distinct_kept(mapping: dict | None, rows: list[dict], days: int, now: float | None = None) -> int:
    """Different rows vector keeps (neither older than the retention nor empty). Equal rows are one log line
    (content_hash), so this is how many lines ClickHouse must have after the send: fewer means rows were lost."""
    cutoff = _cutoff(days, now)
    rule = (mapping or {}).get("@timestamp")
    columns = _mapped_columns(mapping) if mapping else None
    return len({tuple(sorted((str(k), str(v)) for k, v in row.items())) for row in rows
                if not _is_older(rule, row, cutoff) and not _is_empty(columns, row)})


def profile_id(columns) -> str:
    """One saved mapping per header shape: the same column names (any order, any case) give the same ID."""
    names = sorted({str(c).strip().lower() for c in columns if str(c).strip()})
    return hashlib.sha1("\x1f".join(names).encode()).hexdigest()[:12]


def _rule_lines(mapping: dict) -> list[str]:
    """VRL that fills the SADE fields of one row from `row` (the CSV columns) with one saved mapping."""
    lines = []
    prefix = False
    for field in FIELD_NAMES:
        rule = mapping.get(field)
        if not rule:
            continue
        target = "." + vrl_string(field)
        kind = rule["kind"]
        if kind in ("column", "url_path"):  # transforms/normalize keeps only the path of a full URL
            lines.append(f"{target} = get(row, [{vrl_string(rule['column'])}]) ?? null")
        elif kind == "fixed":
            lines.append(f"{target} = {vrl_string(rule['value'])}")
        elif kind == "join":
            a, b = vrl_string(rule["column"]), vrl_string(rule["column2"])
            # Trimmed so a row with both columns empty has no time (and can count as empty below).
            lines.append(f'{target} = strip_whitespace((to_string(get(row, [{a}]) ?? "") ?? "") + " " + (to_string(get(row, [{b}]) ?? "") ?? ""))')
        elif kind == "request_line":
            # Only a value with at least "METHOD PATH" is split, so a column that holds just a path is not misread.
            var = "rl_" + ("method" if field == "http.request.method" else "path")
            lines += [
                f'{var} = split(strip_whitespace(to_string(get(row, [{vrl_string(rule["column"])}]) ?? "") ?? ""), " ")',
                f"if length({var}) >= 2 {{ {target} = {var}[{REQUEST_LINE[field]}] }}",
            ]
        elif kind == "path_prefix":
            prefix = True
    if prefix:
        lines += [
            f'p = to_string({_field("url.path")}) ?? ""',
            "if match(p, r'^[A-Za-z][A-Za-z0-9+.-]*://') {",
            "  u, err = parse_url(p)",
            '  if err == null { p = to_string(u.path) }',
            "}",
            'segments = split(p, "/")',
            '."service.name" = segments[1]',
        ]
    return lines


def traceparent_lines(src: str, dst: str) -> list[str]:
    """VRL that copies a W3C traceparent column or key of the object `src` into `dst`, with no mapping (issue #169).
    Names compared ignoring case: traceparent, trace_parent, or a key ending in .traceparent (headers.traceparent).
    transforms/normalize reads trace.id, span.id or parent.id from it and drops it: the value itself is not stored."""
    return [
        "tp_value = null",
        f"for_each({src}) -> |tp_key, tp_v| {{",
        "  tp_name = downcase(tp_key)",
        '  if tp_value == null && (tp_name == "traceparent" || tp_name == "trace_parent" || ends_with(tp_name, ".traceparent")) {',
        "    tp_value = tp_v",
        "  }",
        "}",
        f"if is_string(tp_value) {{ {dst} = tp_value }}",
    ]


def _profiles(mapping_or_profiles: dict) -> dict:
    """{profile ID: mapping}. A plain mapping (field → rule) is the one profile "" used before anything is saved."""
    if all(key in FIELD_NAMES for key in mapping_or_profiles):
        return {"": mapping_or_profiles}
    return mapping_or_profiles


def _field(name: str) -> str:
    """A mapped field read so VRL cannot know its type. A field the mapping never fills is null and one it fills with a
    fixed value is a string, so `to_string(."<field>") ?? ""` would be a compile error (E651, unnecessary error
    coalescing) and vector would refuse the whole CSV transform."""
    return f"(get(., [{vrl_string(name)}]) ?? null)"


def _csv_access_lines() -> list[str]:
    """A CSV observation requires upload provenance and row-level evidence, never just an external IP."""
    return [
        "if is_object(access_context) {",
        '  ac_env = to_string(access_context.environment) ?? ""',
        '  ac_role = to_string(access_context.role) ?? ""',
        '  ac_col = to_string(access_context.source_ip_column) ?? ""',
        '  ac_ip = strip_whitespace(to_string(get(row, [ac_col]) ?? "") ?? "")',
        '  if access_context.verified_forwarded == true {',
        '    ac_first = null',
        '    ac_public = null',
        '    for_each(split(ac_ip, ",")) -> |_i, value| {',
        '      candidate = replace(strip_whitespace(value), r\'^(?i)::ffff:(\\d{1,3}(?:\\.\\d{1,3}){3})$\', "$$1")',
        '      if is_ipv4(candidate) || is_ipv6(candidate) {',
        '        if ac_first == null { ac_first = candidate }',
        '        ac_private = false',
        '        for_each([' + ", ".join(f'"{cidr}"' for cidr in INTERNAL_CIDRS) + ']) -> |_j, cidr| {',
        '          if ip_cidr_contains(cidr, candidate) ?? false { ac_private = true }',
        '        }',
        '        if !ac_private { ac_public = candidate }',
        '      }',
        '    }',
        '    ac_pick = if ac_public != null { ac_public } else { ac_first }',
        '    ac_ip = string(ac_pick) ?? ""',
        '  }',
        f'  ac_status = to_int({_field("http.response.status_code")}) ?? null',
        f'  ac_service = to_string({_field("service.name")}) ?? ""',
        f'  ac_path = to_string({_field("url.path")}) ?? ""',
        '  if ac_env != "" && ac_ip != "" && ac_status != null && ac_path != "" {',
        '    if ac_role == "app" && ac_service != "" {',
        f'      ac_route = to_string({_field("http.route")}) ?? ""',
        '      if ac_route == "" { ac_route = ac_path }',
        '      ac_matched = match(ac_route, r\'^/[A-Za-z0-9._~/:{}-]{0,511}$$\')',
        '      ."sade.access_event" = {"environment": ac_env, "service": ac_service, "role": "app",',
        '        "route_matched": ac_matched, "route": ac_route, "source_ip": ac_ip, "csv_attested": true}',
        '    } else if ac_role == "gateway" {',
        '      ac_target = to_string(access_context.target_service) ?? ""',
        '      ac_up_col = to_string(access_context.upstream_status_column) ?? ""',
        '      ac_up = to_int(get(row, [ac_up_col]) ?? null) ?? null',
        f'      ac_dest = to_string({_field("destination.address")}) ?? ""',
        '      if ac_target != "" && (ac_dest == ac_target || starts_with(ac_dest, ac_target + ":")) {',
        '        ."sade.access_event" = {"environment": ac_env, "service": ac_target, "role": "gateway",',
        '          "target": true, "target_conflict": false, "no_upstream": false,',
        '          "upstream_status": ac_up, "source_ip": ac_ip, "csv_attested": true}',
        '      }',
        '    }',
        '  }',
        '}',
    ]


def vrl(mapping_or_profiles: dict) -> str:
    """Each row carries the ID of the mapping saved for its file's header (`profile`); that mapping fills the fields.
    A row none of whose mapped columns has a value is dropped (the preview counts it as skipped)."""
    profiles = _profiles(mapping_or_profiles)
    # detections: type codes backend found in the body columns (services/log_detection.py). Kept only when it is
    # a list of strings; otherwise the field is left out and ClickHouse stores [].
    lines = ["row = object(.row) ?? {}", "detections = .detections", "priority_evidence = .priority_evidence",
             "access_context = .access_context"]
    if list(profiles) == [""]:
        lines += ['. = {"log.source": "csv"}'] + _rule_lines(profiles[""])
    else:
        lines += ['profile = to_string(.profile) ?? ""', '. = {"log.source": "csv"}']
        for i, (pid, mapping) in enumerate(sorted(profiles.items())):
            keyword = "if" if i == 0 else "} else if"
            lines.append(f"{keyword} profile == {vrl_string(pid)} {{")
            lines += ["  " + line for line in _rule_lines(mapping)]
        lines.append("}")
    # Checked before the detections are added, so they never make an empty row look filled.
    lines += ["if length(compact(.)) <= 1 { abort }"]
    # The whole original row, columns the mapping does not use included: normalize puts it into content_hash, so
    # two requests that differ only there (response size, user agent) in the same second stay two rows.
    lines += ['."sade.line" = sha2(encode_json(row), variant: "SHA-256")']
    lines += traceparent_lines("row", '."sade.traceparent"')
    lines += _csv_access_lines()
    lines += [
        "labels, err = array(detections)",
        "if err == null {",
        "  bad = filter(labels) -> |_i, v| { !is_string(v) }",
        '  if length(bad) == 0 { ."sade.detections" = labels }',
        "}",
    ]
    # CSV metadata is computed with its saved rules in Python, before any URL/body values are removed.
    # Old envelopes stay legacy; a fixed mapping value is not a runtime observation.
    lines += ['if is_object(priority_evidence) { ."sade.priority_evidence" = priority_evidence }']
    return "\n".join(lines)


def transform_yaml(mapping_or_profiles: dict) -> str:
    body = "\n".join("  " + line for line in vrl(mapping_or_profiles).splitlines())
    return (
        "# Generated by backend from ops.log_csv_profile. Do not edit; save the mapping in the dashboard instead.\n"
        "type: remap\n"
        "inputs:\n"
        "  - csv_upload\n"
        "source: |\n"
        f"{body}\n"
    )


# The CSV transform's component ID carries a hash of its rules: csv_<hash>_mapping (normalize reads every
# *_mapping). vector's API lists the components it runs, so backend sends rows only once vector runs the transform
# with the rules saved for them (issue #48: rows sent before vector reloaded matched no profile and were dropped).
CSV_TRANSFORM = re.compile(r"^csv(?:_[0-9a-f]{10})?_mapping\.yaml$")


def transform_id(mapping_or_profiles: dict) -> str:
    return "csv_" + hashlib.sha1(vrl(mapping_or_profiles).encode()).hexdigest()[:10] + "_mapping"


def _write_named(directory: str, name: str, text: str, earlier: re.Pattern) -> Path:
    # Startup and mapping updates both pass through here. Upload replicas share
    # only these two transforms; they must never run Kafka consumers or syslog.
    replica_dir = os.environ.get("SADE_VECTOR_UPLOAD_MAPPING_DIR")
    if replica_dir and Path(replica_dir) != Path(directory):
        _replace_transform(replica_dir, name, text, earlier)
    return _replace_transform(directory, name, text, earlier)


def _replace_transform(directory: str, name: str, text: str, earlier: re.Pattern) -> Path:
    """Write transforms/<name> and remove the transforms of earlier rules (file names matching `earlier`). The file
    is replaced atomically so vector never reads half of it; the temp file sits outside transforms/."""
    path = Path(directory) / "transforms" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix="." + name.split("_", 1)[0] + "_mapping.", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    for old in path.parent.iterdir():
        if old.name != name and earlier.match(old.name):
            old.unlink(missing_ok=True)
    return path


def write_transform(mapping_or_profiles: dict, directory: str) -> Path:
    """Write transforms/<transform_id>.yaml and remove the CSV transforms of earlier rules (csv_mapping.yaml too,
    the name before #48)."""
    return _write_named(directory, transform_id(mapping_or_profiles) + ".yaml", transform_yaml(mapping_or_profiles),
                        CSV_TRANSFORM)


# Uploaded lines get the same treatment as CSV rows (#48): the transform's ID carries a hash of its rules, and backend
# sends the lines only once vector runs it. The Data Types rules are read on each upload, as for CSV.
LINES_TRANSFORM = re.compile(r"^lines_[0-9a-f]{10}_mapping\.yaml$")
LINES_INPUT = "lines_upload"


def lines_vrl(mapping: dict, rules: log_detection.UserRules | None = None) -> str:
    return stream_vrl(mapping, LINES, rules=rules)


def lines_transform_id(mapping: dict, rules: log_detection.UserRules | None = None) -> str:
    return "lines_" + hashlib.sha1(lines_vrl(mapping, rules).encode()).hexdigest()[:10] + "_mapping"


def lines_transform_yaml(mapping: dict, rules: log_detection.UserRules | None = None) -> str:
    body = "\n".join("  " + line for line in lines_vrl(mapping, rules).splitlines())
    return (
        "# Generated by backend from ops.log_mapping (source=lines). Do not edit; save the mapping in the dashboard.\n"
        "type: remap\n"
        "inputs:\n"
        f"  - {LINES_INPUT}\n"
        "drop_on_abort: true\n"
        "source: |\n"
        f"{body}\n"
    )


def write_lines_transform(mapping: dict, directory: str, rules: log_detection.UserRules | None = None) -> str:
    """Write the lines transform for `mapping`; returns its component ID (lines_<hash>_mapping)."""
    component = lines_transform_id(mapping, rules)
    _write_named(directory, component + ".yaml", lines_transform_yaml(mapping, rules), LINES_TRANSFORM)
    return component


# ── Streaming sources (syslog, kafka) ──

TOPIC_NAME = re.compile(r"^[A-Za-z0-9._-]{1,249}$")
MAX_TOPIC_NAMES = 20
POC_PROFILE = "sade.fastify_poc"
GATEWAY_PROFILE = "sade.gateway_observation"
POC_NAMES = ("environment", "gateway_service", "app_service")
POC_TOPICS = ("gateway_topic", "app_topic")


def _gateway_profile(rule, source: str, *, legacy: bool = False) -> dict:
    required = {*POC_NAMES, *POC_TOPICS}
    optional = set() if legacy else {"client_address", "upstream_address_field", "upstream_status_field", "allow_path_rewrite"}
    if source != "kafka" or not isinstance(rule, dict) or not required <= set(rule) <= required | optional:
        raise MappingError("Gateway observations require the Kafka environment, service names and two role topics")
    for key in POC_NAMES:
        if not isinstance(rule[key], str) or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", rule[key]):
            raise MappingError(f"Gateway observation: invalid {key}")
    for key in POC_TOPICS:
        if not isinstance(rule[key], str) or not TOPIC_NAME.fullmatch(rule[key]):
            raise MappingError(f"Gateway observation: invalid {key}")
    if rule["gateway_topic"] == rule["app_topic"] or rule["gateway_service"] == rule["app_service"]:
        raise MappingError("Gateway observations require distinct gateway and app topics and services")
    profile = dict(rule)
    for key in ("upstream_address_field", "upstream_status_field"):
        if key in profile:
            profile[key] = _text(profile[key], key)
    if "allow_path_rewrite" in profile and type(profile["allow_path_rewrite"]) is not bool:
        raise MappingError("allow_path_rewrite must be a boolean")
    if "client_address" in profile:
        address = profile["client_address"]
        kind = address.get("kind") if isinstance(address, dict) else None
        fields = {"kind", "field"} if kind == "verified_field" else {"kind", "field", "peer_field", "trusted_proxy_cidrs"}
        if kind not in ("verified_field", "xff") or set(address) != fields:
            raise MappingError("Set a verified_field or xff client_address with exactly the supported fields")
        address = dict(address)
        address["field"] = _text(address["field"], "client_address field")
        verified_field = address["field"] if kind == "verified_field" else _text(address["peer_field"], "client_address peer_field")
        field_key = re.sub(r"[^a-z0-9]", "", verified_field.lower())
        if any(marker in field_key for marker in ("forwarded", "header", "xff", "xrealip")):
            raise MappingError("The verified address or direct peer must come from a source field, not a forwarding header")
        if kind == "xff":
            address["peer_field"] = verified_field
            cidrs = address["trusted_proxy_cidrs"]
            if not isinstance(cidrs, list) or not 1 <= len(cidrs) <= 32 or address["field"] == address["peer_field"]:
                raise MappingError("XFF requires a separate direct-peer field and 1 to 32 trusted proxy CIDRs")
            try:
                nets = [ipaddress.ip_network(cidr) for cidr in cidrs if isinstance(cidr, str) and "/" in cidr and "%" not in cidr]
            except ValueError:
                raise MappingError("Invalid trusted proxy CIDR") from None
            if len(nets) != len(cidrs) or any(net.prefixlen == 0 or (
                net.version == 6 and net.overlaps(ipaddress.ip_network("::ffff:0:0/96"))) for net in nets):
                raise MappingError("Use explicit non-default CIDRs and IPv4 CIDRs for mapped IPv4 peers")
            address["trusted_proxy_cidrs"] = sorted({str(net) for net in nets})
        profile["client_address"] = address
    return profile


def _topic_names(value, source: str) -> dict:
    """service.name per Kafka topic: {"orders-log": "order"}. Empty names are left out."""
    if value in (None, {}):
        return {}
    if source != "kafka":
        raise MappingError("service.name: a name per topic is only for Kafka")
    if not isinstance(value, dict) or len(value) > MAX_TOPIC_NAMES:
        raise MappingError(f"service.name: topics must map at most {MAX_TOPIC_NAMES} topic names to service names")
    clean = {}
    for topic, name in value.items():
        if not isinstance(topic, str) or not TOPIC_NAME.match(topic):
            raise MappingError("service.name: topic names may use letters, numbers, '.', '_' and '-'")
        if isinstance(name, str) and not name.strip():
            continue
        clean[topic] = _text(name, f"service.name for topic {topic}").strip()
    return clean


def validate_stream(mapping, source: str = "kafka") -> dict:
    """Alias rules (message keys tried in order). service.name may also name the service per Kafka topic
    ({"kind": "alias", "keys": [...], "topics": {"<topic>": "<service>"}}); its keys may then be empty.
    Uploaded lines (source "lines") may give a field one value for every line: {"kind": "fixed", "value": "shop"}."""
    if not isinstance(mapping, dict):
        raise MappingError("mapping must be an object")
    if POC_PROFILE in mapping and GATEWAY_PROFILE in mapping:
        raise MappingError("Configure only one gateway observation profile per Kafka mapping")
    clean = {}
    for field, rule in mapping.items():
        if field in (POC_PROFILE, GATEWAY_PROFILE):
            clean[field] = _gateway_profile(rule, source, legacy=field == POC_PROFILE)
            continue
        if field == LINES_GATEWAY and source == LINES:
            clean[field] = _lines_gateway_profile(rule)
            continue
        if field not in FIELD_NAMES:
            raise MappingError(f"unknown field {field!r}")
        if rule is None:
            continue
        if source == LINES and isinstance(rule, dict) and rule.get("kind") == "fixed":
            clean[field] = {"kind": "fixed", "value": _text(rule.get("value"), f"{field} value").strip()}
            continue
        if not isinstance(rule, dict) or rule.get("kind") != "alias":
            raise MappingError(f"{field}: streaming mapping only supports alias rules")
        if field != "service.name" and rule.get("topics"):
            raise MappingError(f"{field}: only service.name can be set per topic")
        topics = _topic_names(rule.get("topics"), source) if field == "service.name" else {}
        keys = rule.get("keys")
        if not isinstance(keys, list) or (not keys and not topics):
            raise MappingError(f"{field}: keys must be a non-empty list")
        clean[field] = {"kind": "alias", "keys": [_text(k, f"{field} key") for k in keys]}
        if topics:
            clean[field]["topics"] = topics
    return clean


def default_stream_mapping() -> dict:
    return {f: {"kind": "alias", "keys": list(keys)} for f, keys in DEFAULT_ALIASES.items()}


# Uploaded lines also suggest the X-Forwarded-For header of a Caddy log: their transform uses it only when the direct
# peer is inside the customer's network (_LINES_FORWARDED). Kafka and syslog have no such check, so they do not.
LINES_FORWARDED_KEYS = ["request.headers.X-Forwarded-For", "request.headers.x-forwarded-for"]


def lines_default_mapping() -> dict:
    mapping = default_stream_mapping()
    for field, keys in PROXY_ALIASES.items():
        mapping[field]["keys"] += keys
    mapping["network.forwarded_ip"]["keys"] += LINES_FORWARDED_KEYS
    return mapping


def _stream_aliases_block(mapping: dict) -> list[str]:
    """Compile ordered alias lookups once instead of looping over every key for every event.

    The quoted references address *flat* keys, including literal dots. Keep dynamic lookup for
    arbitrary customer key names. compact has the same empty-value semantics as the old array
    of candidates; false, zero, and the first nonempty alias still win.
    """
    lines = ["f = flatten(b)", "aliases = {"]
    for field in FIELD_NAMES:
        rule = mapping.get(field)
        if not rule or rule.get("kind") == "fixed":
            continue
        if not rule["keys"]:
            continue  # Kafka service name supplied solely by topic.
        values = ", ".join(f"f.{vrl_string(k)}" if re.fullmatch(r"[A-Za-z0-9_.@-]+", k)
                           else f"get(f, [{vrl_string(k)}]) ?? null" for k in rule["keys"])
        lines.append(f"  {vrl_string(field)}: compact([{values}])[0],")
    lines += ["}", "out = filter(aliases) -> |_key, value| { value != null }"]
    return lines


def _fixed_lines(mapping: dict) -> list[str]:
    """Fields given one value for every line (uploaded lines: the service name chosen on the screen)."""
    return [f"out.{vrl_string(field)} = {vrl_string(rule['value'])}" for field in FIELD_NAMES
            if (rule := mapping.get(field)) and rule.get("kind") == "fixed"]


# Access log lines of nginx and Apache. Only the start has to be the combined (or common) layout, so a log_format that
# adds fields after it is read too: nginx "main" ("$http_x_forwarded_for"), $request_time, $upstream_addr, key=value
# pairs (rt=0.012 upstream_addr=10.0.3.7:8080). Vector's parse_nginx_log matches the whole line and failed on them.
ACCESS_LOG = (r'^(?P<client>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3})'
              r' (?P<size>\S+)(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)")?(?P<rest>.*)$')
# The added fields, one by one: key=value (quoted or not), a quoted value, or a bare word.
ACCESS_TOKENS = r'(?:(?P<k>[A-Za-z_][A-Za-z0-9_.-]*)=(?:"(?P<kq>[^"]*)"|(?P<kv>\S*)))|(?:"(?P<q>[^"]*)")|(?P<w>\S+)'
IP_LIST = r"^[0-9A-Fa-f.:]+(?:\s*,\s*[0-9A-Fa-f.:]+)*$"
HOST_PORTS = r"^[A-Za-z0-9._-]+:\d+(?:\s*[,:]\s*[A-Za-z0-9._-]+:\d+)*$"


def _access_lines(src: str, dst: str) -> list[str]:
    """`dst` from an access log line. The added fields are named so the mapping can use them: key=value by its key
    (host= is the requested virtual host, so it becomes http_host, not a host.name candidate);
    a quoted list of IPs right after the user agent is http_x_forwarded_for (nginx "main"); host:port values are
    upstream_addr; a number with a fraction is request_time; anything else extra_1, extra_2, ... "-" is no value."""
    a, m = f"{dst}_a", f"{dst}_m"
    return [
        f"{a}, {dst}_aerr = parse_regex({src}, r'{ACCESS_LOG}')",
        f"if {dst}_aerr == null {{",
        f'  {dst} = {{"@timestamp": {a}.time, "request": {a}.request, "http.response.status_code": {a}.status,',
        f'         "client.ip": {a}.client}}',
        f'  if {a}.user != "-" {{ {dst}.remote_user = {a}.user }}',
        f'  if {a}.size != "-" {{ {dst}.body_bytes_sent = {a}.size }}',
        f'  if is_string({a}.referer) && {a}.referer != "-" {{ {dst}.http_referer = {a}.referer }}',
        f'  if is_string({a}.agent) && {a}.agent != "-" {{ {dst}.http_user_agent = {a}.agent }}',
        f"  {dst}_extra = 0",
        f"  {dst}_pos = 0",
        f"  {dst}_toks = parse_regex_all(strip_whitespace(to_string({a}.rest)), r'{ACCESS_TOKENS}') ?? []",
        f"  for_each({dst}_toks) -> |_{dst}_i, {m}| {{",
        f"    if is_string({m}.k) {{",
        f"      {dst}_v = {m}.kq",
        f"      if {dst}_v == null {{ {dst}_v = {m}.kv }}",
        f'      if is_string({dst}_v) && {dst}_v != "-" && {dst}_v != "" {{',
        # host=$host is the requested virtual host, not the server that wrote the log (host.name)
        f'        {dst}_key = if {m}.k == "host" {{ "http_host" }} else {{ string!({m}.k) }}',
        f"        {dst} = set!({dst}, [{dst}_key], {dst}_v)",
        "      }",
        "    } else {",
        f"      {dst}_quoted = is_string({m}.q)",
        f"      {dst}_v = if {dst}_quoted {{ {m}.q }} else {{ {m}.w }}",
        f'      if is_string({dst}_v) && {dst}_v != "-" && {dst}_v != "" {{',
        f"        {dst}_s = string!({dst}_v)",
        f'        {dst}_name = ""',
        f"        if {dst}_quoted && {dst}_pos == 0 && match({dst}_s, r'{IP_LIST}') {{",
        f'          {dst}_name = "http_x_forwarded_for"',
        f"        }} else if match({dst}_s, r'^\\d+\\.\\d+$') && !exists({dst}.request_time) {{",
        f'          {dst}_name = "request_time"',
        f"        }} else if match({dst}_s, r'{HOST_PORTS}') && !exists({dst}.upstream_addr) {{",
        f'          {dst}_name = "upstream_addr"',
        "        } else {",
        f"          {dst}_extra = {dst}_extra + 1",
        f'          {dst}_name = "extra_" + to_string({dst}_extra)',
        "        }",
        f"        {dst} = set!({dst}, [{dst}_name], {dst}_s)",
        "      }",
        f"      {dst}_pos = {dst}_pos + 1",
        "    }",
        "  }",
        "}",
    ]


def parse_lines(src: str, dst: str) -> list[str]:
    """VRL that reads the string `src` as a JSON object or an nginx/Apache access log line (combined or common, with
    fields added after them) into the object `dst` (null when none fits). Shared by the mapping transform and the
    sample shown on the mapping screen."""
    return [
        f"{dst} = null",
        f"{dst}_j, {dst}_jerr = parse_json({src})",
        f"if {dst}_jerr == null && is_object({dst}_j) {{",
        f"  {dst} = {dst}_j",
        "} else {",
        *["  " + line for line in _access_lines(src, dst)],
        "}",
    ]


# Shippers (Filebeat, Fluent Bit, Logstash) wrap the original line: {"message": "<nginx line>", "host": {...}} or
# {"log": "...", "kubernetes": {...}}. When message or log holds a line that parses, it is read too: its fields win,
# the shipper's fields stay for the mapping (host.name, kubernetes.labels.app). `line` is the original line
# (content_hash: the same line shipped twice is one line).
UNWRAP = [
    "line = msg",
    "if is_object(b) {",
    '  inner = get(b, ["message"]) ?? null',
    '  if !is_string(inner) { inner = get(b, ["log"]) ?? null }',
    "  if is_string(inner) {",
    "    s2 = strip_whitespace(string!(inner))",
    *["    " + line for line in parse_lines("s2", "ib")],
    "    if is_object(ib) {",
    "      b = merge(object!(b), object!(ib))",
    "      line = s2",
    "    }",
    "  }",
    "}",
]

_BODY_PARSE = [
    'msg = strip_whitespace(to_string(.message) ?? "")',
    *parse_lines("msg", "b"),
    *UNWRAP,
    'if !is_object(b) { abort "unparsed" }',
    "b = object!(b)",
]

_BODY_EXTRACT = [
    'req = b."http.request.body.content"',
    'if req == null { req = get(b, ["http", "request", "body", "content"]) ?? null }',
    "if req == null { req = b.request_body }",
    "if req == null { req = b.req_body }",
    'res = b."http.response.body.content"',
    'if res == null { res = get(b, ["http", "response", "body", "content"]) ?? null }',
    "if res == null { res = b.response_body }",
    "if res == null { res = b.resp_body }",
]

_POST_PROCESS = [
    'if out."url.path" == null && is_string(f.request) {',
    '  parts = split(string!(f.request), " ")',
    "  if length(parts) >= 2 {",
    '    out."http.request.method" = parts[0]',
    '    out."url.path" = parts[1]',
    "  }",
    "}",
    # network.forwarded_ip is left as a whole X-Forwarded-For list: transforms/normalize picks one IP for every
    # input the same way (rightmost public), so syslog and Kafka do not keep a client-written leftmost value.
    'if is_string(out."destination.address") && out."destination.port" == null {',
    """  m = parse_regex(string!(out."destination.address"), r'^(?P<h>[^:\\[\\]/]+):(?P<p>\\d+)$') ?? null""",
    "  if is_object(m) {",
    '    out."destination.address" = m.h',
    '    out."destination.port" = m.p',
    "  }",
    "}",
    "if req != null {",
    "  if is_object(req) || is_array(req) { req = encode_json(req) }",
    '  out."http.request.body.content" = req',
    "}",
    "if res != null {",
    "  if is_object(res) || is_array(res) { res = encode_json(res) }",
    '  out."http.response.body.content" = res',
    "}",
    "",
    # A message that is neither a request nor a call (a syslog line about disk space) is dropped. A call with no
    # method and path (a database call: destination and port) or a row that only links a trace is kept: Flow draws
    # database lines and trace lines from such rows.
    'if out."http.request.method" == null && out."url.path" == null && out."destination.address" == null'
    ' && out."trace.id" == null && out."span.id" == null && out."sade.traceparent" == null { abort "not_http" }',
]
# Uploaded lines only (a proxy's access log such as Caddy's, which logs the request headers as lists).
# A forwarding header is what the client sent, so it is used only when the direct peer (client.ip) is an address
# inside the customer's network (a load balancer or CDN edge in front); from a public peer it is dropped, or a client
# could hide an outside request behind X-Forwarded-For: 10.0.0.1. With no peer address it is kept, as for other inputs.
# Several header values are joined into the comma-separated list normalize reads.
INTERNAL_CIDRS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
                  "fc00::/7", "fe80::/10", "::1/128"]
_LINES_FORWARDED = [
    'fw = get(out, ["network.forwarded_ip"]) ?? null',
    'if is_array(fw) { fw = join(array!(fw), ", ") ?? null }',
    'if is_string(fw) { out."network.forwarded_ip" = fw } else { out = remove!(out, ["network.forwarded_ip"]) }',
    'peer = strip_whitespace(to_string(get(out, ["client.ip"]) ?? "") ?? "")',
    "pm = parse_regex(peer, r'^\\[(?P<h>[^\\]]+)\\]:\\d+$') ?? parse_regex(peer, r'^(?P<h>\\d{1,3}(?:\\.\\d{1,3}){3}):\\d+$') ?? null",
    "if is_object(pm) { peer = string!(pm.h) }",
    "peer = replace(peer, r'^(?i)::ffff:(\\d{1,3}(?:\\.\\d{1,3}){3})$', \"$$1\")",
    'if is_string(fw) && (is_ipv4(peer) || is_ipv6(peer)) {',
    '  inside = false',
    "  for_each([" + ", ".join(f'"{cidr}"' for cidr in INTERNAL_CIDRS) + "]) -> |_i, cidr| {",
    '    if ip_cidr_contains(cidr, peer) ?? false { inside = true }',
    '  }',
    '  if !inside { out = remove!(out, ["network.forwarded_ip"]) }',
    '}',
]
# Whether the request carried credentials, never their value (sade.auth): "credential" when the logged request headers
# have Authorization, Proxy-Authorization or Cookie (Caddy request.headers, which Caddy writes as REDACTED or []; Traefik
# request_Authorization) or Caddy names an authenticated user (user_id); "none" when the line logs Caddy's request
# headers and none of these; no field otherwise (nginx lines, logs without headers).
_LINES_AUTH = [
    "au_seen = false",
    "au_cred = false",
    "for_each(f) -> |k, _v| {",
    "  lk = downcase(k)",
    "  if match(lk, r'^request\\.headers?(\\.|$)') { au_seen = true }",
    "  if match(lk, r'^request(\\.headers?\\.|_)(authorization|proxy-authorization|cookie)$') { au_cred = true }",
    "}",
    'uid = get(f, ["user_id"]) ?? null',
    'if is_string(uid) && uid != "" { au_cred = true }',
    'if au_cred { out."sade.auth" = "credential" } else if au_seen { out."sade.auth" = "none" }',
]
# Uploaded lines of a gateway (service.type gateway, the service behind it in destination.address) can also attest
# access like the Kafka gateway profile: with an environment named on the screen, each line gets a gateway
# sade.access_event (log_analysis/access_observations.py). The client is the verified address: the forwarded client
# when the direct peer is internal (_LINES_FORWARDED kept the header), else the peer. Delivery to the service is
# established only by an upstream status the line carries (Caddy log_append upstream_status
# {http.reverse_proxy.status_code}); the status Caddy answered with is not used, as Caddy's own basic_auth,
# forward_auth or error pages answer without the service.
LINES_GATEWAY = "sade.lines_gateway"
UPSTREAM_STATUS_KEYS = ["upstream_status", "upstream_status_code", "upstream.status", "http.reverse_proxy.status_code"]


def _lines_gateway_lines(profile: dict | None) -> list[str]:
    if not profile:
        return []
    cidrs = "[" + ", ".join(f'"{cidr}"' for cidr in INTERNAL_CIDRS) + "]"
    keys = "[" + ", ".join(vrl_string(k) for k in UPSTREAM_STATUS_KEYS) + "]"
    return [
        'lg_dest = string(get(out, ["destination.address"]) ?? null) ?? ""',
        "lg_gateway = includes([\"gateway\", \"proxy\", \"ingress\"], downcase(string(get(out, [\"service.type\"]) ?? null) ?? \"\"))",
        "if lg_gateway && match(lg_dest, r'^[a-z0-9][a-z0-9_.-]{0,63}$') {",
        "  lg_up = null",
        f"  for_each({keys}) -> |_i, k| {{ if lg_up == null {{ lg_up = get(f, [k]) ?? null }} }}",
        "  lg_status = if is_integer(lg_up) { lg_up } else { to_int(string(lg_up) ?? \"\") ?? null }",
        "  if is_integer(lg_status) && (int!(lg_status) < 100 || int!(lg_status) > 599) { lg_status = null }",
        "  lg_ip = null",
        '  lg_fw = string(get(out, ["network.forwarded_ip"]) ?? null) ?? ""',
        '  if lg_fw != "" {',
        "    lg_first = null",
        "    lg_public = null",
        '    for_each(split(lg_fw, ",")) -> |_i, lg_v| {',
        "      lg_s = replace(strip_whitespace(lg_v), r'^(?i)::ffff:(\\d{1,3}(?:\\.\\d{1,3}){3})$', \"$$1\")",
        "      if is_ipv4(lg_s) || is_ipv6(lg_s) {",
        "        if lg_first == null { lg_first = lg_s }",
        "        lg_inside = false",
        f"        for_each({cidrs}) -> |_j, cidr| {{ if ip_cidr_contains(cidr, lg_s) ?? false {{ lg_inside = true }} }}",
        "        if !lg_inside { lg_public = lg_s }",
        "      }",
        "    }",
        "    lg_ip = if lg_public != null { lg_public } else { lg_first }",
        "  } else if is_ipv4(peer) || is_ipv6(peer) {",
        "    lg_ip = peer",
        "  }",
        f'  out."sade.access_event" = {{"environment": {vrl_string(profile["environment"])}, "service": lg_dest, "role": "gateway",',
        '    "target": true, "target_conflict": false, "no_upstream": false, "upstream_status": lg_status, "source_ip": lg_ip,',
        '    "allow_path_rewrite": false}',
        "}",
    ]


def _lines_gateway_profile(rule) -> dict:
    if not isinstance(rule, dict) or set(rule) != {"environment"} or not isinstance(rule["environment"], str) \
            or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", rule["environment"]):
        raise MappingError("Gateway lines: environment must be a lower-case name such as prod")
    return {"environment": rule["environment"]}


_MERGE = ". = merge(compact(_d), out)"
# The original message for content_hash (normalize), as CSV rows send their whole row.
_LINE = '."sade.line" = sha2(line, variant: "SHA-256")'

def _to_zone_lines(zone: str, base: str) -> list[str]:
    """`t` was read from a time without a zone in `base`; read the same wall-clock time in `zone` instead. The offset
    of `zone` is looked up at that time (twice, so a time next to a daylight saving change gets the right one)."""
    z, b = vrl_string(zone), vrl_string(base)
    return [
        f'tz_wall = parse_timestamp!(format_timestamp!(timestamp!(t), "%Y-%m-%dT%H:%M:%S%.f", timezone: {b}) + "+00:00",'
        ' "%Y-%m-%dT%H:%M:%S%.f%:z")',
        'tz_ms = to_unix_timestamp(tz_wall, unit: "milliseconds")',
        "tz_t = tz_wall",
        "for_each([1, 2]) -> |_k, _n| {",
        f'  tz_o = format_timestamp!(tz_t, "%z", timezone: {z})',
        '  tz_sign = if starts_with(tz_o, "-") { -1 } else { 1 }',
        "  tz_s = (to_int!(slice!(tz_o, 1, 3)) * 3600 + to_int!(slice!(tz_o, 3, 5)) * 60) * tz_sign",
        '  tz_t = from_unix_timestamp!(tz_ms - tz_s * 1000, unit: "milliseconds")',
        "}",
        "t = tz_t",
    ]


def _time_lines(topic_timezones: dict | None = None, base_zone: str | None = None) -> list[str]:
    """The log time in epoch ms (`ms`), read the same way transforms/normalize reads @timestamp, so the period
    filter and the stored time agree. An unreadable time is dropped here, so the row gets the input's own time
    (Kafka message time, syslog header time) like a log without a time, instead of the storage time.
    A time without a zone is read in the transform's timezone (the source's time zone); topic_timezones (Kafka) reads
    the topics listed in their own zone. The time read is kept as a timestamp, so normalize does not read it again in
    SADE_LOG_TIMEZONE."""
    # get(...) ?? null keeps the values typed as "any", so the ?? fallbacks below compile whatever vector knows.
    zone_lines: list[str] = []
    if topic_timezones and base_zone:
        zone_lines.append('    tz_topic = to_string(_topic) ?? ""')
        for i, (topic, zone) in enumerate(sorted(topic_timezones.items())):
            keyword = "if" if i == 0 else "} else if"
            zone_lines.append(f"    {keyword} tz_topic == {vrl_string(topic)} {{")
            zone_lines += ["      " + line for line in _to_zone_lines(zone, base_zone)]
        zone_lines.append("    }")
    return [
        'v = get(out, ["@timestamp"]) ?? null',
        "t = null",
        's = ""',
        "if is_timestamp(v) {",
        "  t = v",
        "} else if v != null {",
        '  s = strip_whitespace(to_string(v) ?? "")',
        # logback and log4j write the fraction after a comma ($$ is a $ once vector has read the config)
        "  s = replace(s, r'^(\\d{4}-\\d{2}-\\d{2}[ T]\\d{2}:\\d{2}:\\d{2}),(\\d+)', \"$$1.$$2\")",
        "  if match(s, r'^\\d{19}$') {",
        '    t = from_unix_timestamp(to_int(s) ?? 0, unit: "nanoseconds") ?? null',
        "  } else if match(s, r'^\\d{16}$') {",
        '    t = from_unix_timestamp((to_int(s) ?? 0) * 1000, unit: "nanoseconds") ?? null',
        "  } else if match(s, r'^\\d{13}$') {",
        '    t = from_unix_timestamp(to_int(s) ?? 0, unit: "milliseconds") ?? null',
        # Caddy time_format unix_milli_float: milliseconds with a fraction
        "  } else if match(s, r'^\\d{13}\\.\\d+$') {",
        '    t = from_unix_timestamp(to_int((to_float(s) ?? 0.0) * 1000.0), unit: "microseconds") ?? null',
        "  } else if match(s, r'^\\d{10}(\\.\\d+)?$') {",
        '    t = from_unix_timestamp(to_int((to_float(s) ?? 0.0) * 1000.0), unit: "milliseconds") ?? null',
        "  } else {",
        '    t = parse_timestamp(s, "%+") ??',
        '      parse_timestamp(s, "%Y-%m-%dT%H:%M:%S%.f%:z") ??',
        '      parse_timestamp(s, "%Y-%m-%d %H:%M:%S%.f%:z") ??',
        '      parse_timestamp(s, "%Y-%m-%dT%H:%M:%S%.fZ") ??',
        '      parse_timestamp(s, "%Y-%m-%dT%H:%M:%S%.f") ??',
        '      parse_timestamp(s, "%Y-%m-%d %H:%M:%S%.f") ??',
        '      parse_timestamp(s, "%Y/%m/%d %H:%M:%S%.f") ??',
        '      parse_timestamp(s, "%d/%b/%Y:%H:%M:%S %z") ??',
        "      null",
        "  }",
        "}",
        # Epoch numbers and times with Z or an offset name their instant; only the others depend on a zone.
        "if t != null && v != null && !is_timestamp(v) {",
        *(["  zoned = match(s, r'(?i)(?:z|[+-]\\d{2}:?\\d{2})$') || match(s, r'^\\d{10,19}(?:\\.\\d+)?$')",
           "  if !zoned {", *zone_lines, "  }"] if zone_lines else []),
        '  out."@timestamp" = t',
        "}",
        'if v != null && t == null { out = remove!(out, ["@timestamp"]) }',
        'if t == null { t = get(_d, ["@timestamp"]) ?? null }',
        'ms = to_unix_timestamp(timestamp(t) ?? now(), unit: "milliseconds")',
    ]


def _within(start: int | None, end: int | None) -> str:
    parts = ([f"ms >= {int(start)}"] if start is not None else []) + ([f"ms < {int(end)}"] if end is not None else [])
    return " && ".join(parts) or "true"


def _window_lines(window: tuple[int | None, int | None]) -> list[str]:
    """Drop messages outside [from, until) in epoch ms."""
    start, end = window
    lines = []
    if start is not None:
        lines.append(f'if ms < {int(start)} {{ abort "period" }}')
    if end is not None:
        lines.append(f'if ms >= {int(end)} {{ abort "period" }}')
    return lines


def _offsets_literal(offsets: dict) -> str:
    return "{" + ", ".join(
        f"{vrl_string(topic)}: {{" + ", ".join(f"{vrl_string(str(part))}: {int(off)}" for part, off in parts.items()) + "}"
        for topic, parts in offsets.items()) + "}"


def _read_before_lines(read_before: list[dict]) -> list[str]:
    """A new Kafka group reads the topic again. A message an earlier group read (offset from where it started up to
    where it stopped) and stored (its time inside that group's period) is dropped, so each message is stored once
    when the period changes. Entries without a stop offset add nothing."""
    lines = []
    for entry in read_before:
        if not entry.get("committed"):
            continue
        lines.append(f"seen = to_int(get({_offsets_literal(entry['committed'])}, [k_topic, k_part]) ?? -1) ?? -1")
        lines.append(f"first = to_int(get({_offsets_literal(entry.get('started') or {})}, [k_topic, k_part]) ?? 0) ?? 0")
        lines.append(f"if k_off >= first && k_off < seen && {_within(entry.get('from'), entry.get('until'))} {{ abort \"already_read\" }}")
    if not lines:
        return []
    return ['k_topic = to_string(.topic) ?? ""', 'k_part = to_string(.partition) ?? ""', "k_off = to_int(.offset) ?? -1",
            *lines]


def _topic_name_lines(names: dict) -> list[str]:
    """Kafka: the service name given for a topic wins over the message's own value (a topic of one service whose
    lines carry no service, or carry a container name instead)."""
    lines = ['tn_topic = to_string(_topic) ?? ""']
    for i, (topic, name) in enumerate(sorted(names.items())):
        keyword = "if" if i == 0 else "} else if"
        lines += [f"{keyword} tn_topic == {vrl_string(topic)} {{", f'  ."service.name" = {vrl_string(name)}']
    lines.append("}")
    return lines


def _client_address_lines(address: dict | None) -> list[str]:
    if address is None:
        return ["  po_ip = null"]
    field = vrl_string(address["field"])
    if address["kind"] == "verified_field":
        return [
            f'  po_address = strip_whitespace(string(get(f, [{field}]) ?? null) ?? "")',
            '  po_ip = if is_ipv4(po_address) || is_ipv6(po_address) { po_address } else { null }',
        ]
    peer = vrl_string(address["peer_field"])
    cidrs = list(address["trusted_proxy_cidrs"])
    # Apply the same trust to native and IPv4-mapped spellings without depending on a VRL IP conversion.
    mapped_base = int(ipaddress.IPv6Address("::ffff:0:0"))
    for cidr in address["trusted_proxy_cidrs"]:
        network = ipaddress.ip_network(cidr)
        if network.version == 4:
            cidrs.append(str(ipaddress.IPv6Network((mapped_base + int(network.network_address), 96 + network.prefixlen))))
    cidrs = ", ".join(vrl_string(cidr) for cidr in cidrs)
    return [
        '  po_ip = null',
        f'  po_cidrs = [{cidrs}]',
        f'  po_peer = strip_whitespace(string(get(f, [{peer}]) ?? null) ?? "")',
        '  po_peer_trusted = false',
        '  for_each(po_cidrs) -> |_i, cidr| {',
        '    if ip_cidr_contains(cidr, po_peer) ?? false { po_peer_trusted = true }',
        '  }',
        f'  po_raw = string(get(f, [{field}]) ?? null) ?? ""',
        '  if po_peer_trusted && length(po_raw) > 0 && length(po_raw) <= 4096 {',
        '    po_chain = split(po_raw, ",")',
        '    if length(po_chain) <= 32 {',
        '      po_valid = true',
        '      for_each(po_chain) -> |_i, item| {',
        '        hop = strip_whitespace(item)',
        '        if is_ipv4(hop) || is_ipv6(hop) {',
        '          trusted = false',
        '          for_each(po_cidrs) -> |_j, cidr| { if ip_cidr_contains(cidr, hop) ?? false { trusted = true } }',
        '          if !trusted { po_ip = hop }',
        '        } else { po_valid = false }',
        '      }',
        '      if !po_valid { po_ip = null }',
        '    }',
        '  }',
    ]


def _gateway_access_lines(profile: dict, *, legacy: bool) -> list[str]:
    """Only operator-selected Kafka topics may attest gateway/app observation roles."""
    env, gateway, app = (vrl_string(profile[key]) for key in POC_NAMES)
    gateway_topic, app_topic = (vrl_string(profile[key]) for key in POC_TOPICS)
    if legacy:
        ingress = 'b.direction == "inbound"'
        app_ingress = f'{ingress} && b.msg == "request" && b.to == {app}'
        app_egress = f'b.direction == "outbound" && b.msg == "outbound" && b.from == {app}'
        gateway_fields = ['  out."client.ip" = b.client_ip', '  out."http.request.id" = b.request_id',
                          '  out."http.request.method" = b.method', '  out."url.path" = b.path',
                          '  out."http.response.status_code" = b.status']
        app_fields = [line.replace("b.request_id", "b.reqId") for line in gateway_fields[1:]]
        egress_fields = ['  out."destination.address" = b.to', '  out."http.request.id" = b.reqId']
        upstream_address, upstream_status, dest, route = "b.upstream_addr", "b.upstream_status", "b.to", "b.route"
        address = {"kind": "verified_field", "field": "client_ip"}
    else:
        ingress = 'includes(["ingress", "inbound", "in", "server", "receive", "received"], po_direction)'
        app_ingress = ingress
        app_egress = 'includes(["egress", "outbound", "out", "client", "send", "sent"], po_direction)'
        gateway_fields, app_fields, egress_fields = [], [], []
        upstream_address = ("get(f, [" + vrl_string(profile["upstream_address_field"]) + "]) ?? null"
                            if "upstream_address_field" in profile else "null")
        upstream_status = ("get(f, [" + vrl_string(profile["upstream_status_field"]) + "]) ?? null"
                           if "upstream_status_field" in profile else "null")
        dest, route = 'out."destination.address"', 'out."http.route"'
        address = profile.get("client_address")
    rewrite = "true" if profile.get("allow_path_rewrite") else "false"
    return [
        'po_topic = string(_topic) ?? ""',
        *([] if legacy else ['po_direction = downcase(strip_whitespace(string(get(out, ["network.direction"]) ?? null) ?? ""))']),
        f'if po_topic == {gateway_topic} && {ingress} {{',
        f'  out."service.name" = {gateway}',
        '  out."service.type" = "gateway"',
        '  out."network.direction" = "ingress"',
        '  out."network.forwarded_ip" = null',
        *gateway_fields,
        *_client_address_lines(address),
        *([] if legacy else ['  out."network.forwarded_ip" = po_ip']),
        f'  po_raw_up = {upstream_address}',
        f'  po_raw_status = {upstream_status}',
        f'  po_dest = {dest}',
        '  po_up = string(po_raw_up) ?? ""',
        '  po_us = if is_integer(po_raw_status) { encode_json(po_raw_status) } else { string(po_raw_status) ?? "" }',
        '  po_attempted = match(po_up, r\'^(?:[A-Za-z0-9_.-]+|\\[[0-9A-Fa-f:.]+\\]):[0-9]{1,5}$$\')',
        f'  po_target = po_attempted && po_dest == {app}',
        f'  po_conflict = po_attempted && is_string(po_dest) && po_dest != "" && po_dest != {app}',
        '  po_no_upstream = is_string(po_raw_up) && is_string(po_raw_status) &&',
        '    includes(["", "-"], po_up) && includes(["", "-"], po_us)',
        f'  out."destination.address" = if po_target {{ {app} }} else {{ null }}',
        '  po_up_status = if po_target && match(po_us, r\'^[1-5][0-9]{2}$$\') { to_int(po_us) ?? null } else { null }',
        f'  out."sade.access_event" = {{"environment": {env}, "service": {app}, "role": "gateway",',
        f'    "target": po_target, "target_conflict": po_conflict, "no_upstream": po_no_upstream, "upstream_status": po_up_status, "source_ip": po_ip, "allow_path_rewrite": {rewrite}}}',
        f'}} else if po_topic == {app_topic} && {app_ingress} {{',
        f'  out."service.name" = {app}',
        '  out."network.direction" = "ingress"',
        *app_fields,
        f'  po_route = string({route}) ?? ""',
        '  po_matched = length(po_route) <= 512 && match(po_route, r\'^/[A-Za-z0-9._~/:{}-]*$$\')',
        '  po_route = if po_matched { po_route } else { null }',
        f'  out."sade.access_event" = {{"environment": {env}, "service": {app}, "role": "app",',
        '    "target": true, "target_conflict": false, "no_upstream": false, "upstream_status": null, "route_matched": po_matched, "route": po_route}',
        f'}} else if po_topic == {app_topic} && {app_egress} {{',
        f'  out."service.name" = {app}',
        '  out."network.direction" = "egress"',
        *egress_fields,
        '}',
    ]


def stream_vrl(mapping: dict, source: str, window: tuple[int | None, int | None] | None = None,
               read_before: list[dict] | None = None, topic_timezones: dict | None = None,
               timezone: str | None = None, rules: log_detection.UserRules | None = None) -> str:
    """The stream mapping. Every abort names its reason (unparsed, not_http, period, already_read): the transform
    reroutes dropped messages, so Log Sources can count them by reason (stream_source.dropped_files).
    rules: the Data Types ruleset sade.detections applies (log_detection.saved_rules); None = the built-in types."""
    lines: list[str] = []
    if source == "syslog":
        lines += [
            # RFC 3164 headers carry no zone, and vector's syslog source (0.43) reads them as UTC whatever the
            # timezone setting. Only RFC 5424 sets .version, so read a 3164 header time again in that setting.
            "hdr = .timestamp",
            "if .version == null && is_timestamp(hdr) {",
            '  hdr = parse_timestamp(format_timestamp!(timestamp!(hdr), "%Y-%m-%dT%H:%M:%S%.f"), "%Y-%m-%dT%H:%M:%S%.f") ?? hdr',
            "}",
            '_d = {"log.source": "syslog", "@timestamp": hdr, "host.name": .hostname, "service.name": .appname}',
        ]
    elif source == LINES:
        # Stored as "csv", the source of every uploaded file: an upload is cancelled, counted and deleted the same way
        # (services/log_store.py). No time of its own: a line without one gets the storage time.
        lines.append('_d = {"log.source": "csv"}')
    else:
        lines.append('_d = {"log.source": "kafka", "@timestamp": .timestamp}')
        lines.append("_topic = .topic")
    lines.append("")
    lines.extend(_BODY_PARSE)
    lines.append("")
    lines.extend(_BODY_EXTRACT)
    lines.append("")
    lines.extend(_stream_aliases_block(mapping))
    profile_key = GATEWAY_PROFILE if GATEWAY_PROFILE in mapping else POC_PROFILE
    profile = mapping.get(profile_key)
    if source == "kafka" and profile is not None:
        lines.extend(_gateway_access_lines(_gateway_profile(profile, source, legacy=profile_key == POC_PROFILE),
                                           legacy=profile_key == POC_PROFILE))
    lines.extend(traceparent_lines("f", 'out."sade.traceparent"'))
    lines.append("")
    lines.extend(_time_lines(topic_timezones if source == "kafka" else None, timezone))
    if window and (window[0] is not None or window[1] is not None):
        lines.extend(_window_lines(window))
    if read_before:
        lines.extend(_read_before_lines(read_before))
    lines.append("")
    lines.extend(_POST_PROCESS)
    if source == LINES:
        lines.extend(_LINES_FORWARDED)
        lines.extend(_LINES_AUTH)
        # after the "not_http" check: a fixed gateway destination does not make Caddy's own log lines calls
        lines.extend(_fixed_lines(mapping))
        lines.extend(_lines_gateway_lines(mapping.get(LINES_GATEWAY)))
    lines.append("")
    lines.append('out."url.scheme" = get(f, ["url.scheme"]) ?? null')
    lines.extend(log_detection.vrl_lines(rules))
    lines.append('out = remove!(out, ["url.scheme"])')
    lines.append("")
    lines.append(_MERGE)
    topic_names = (mapping.get("service.name") or {}).get("topics") or {}
    if source == "kafka" and topic_names:
        if profile is not None:
            topic_names = {topic: name for topic, name in topic_names.items()
                           if topic not in (profile["gateway_topic"], profile["app_topic"])}
    if source == "kafka" and topic_names:
        lines.extend(_topic_name_lines(topic_names))
    if source == "kafka":
        # Neither service.name nor host.name mapped (a bare nginx line): the topic names the service, so the row
        # is not left out of every API (log_analysis needs one of the two).
        lines.append('if ."service.name" == null && ."host.name" == null { ."service.name" = _topic }')
    lines.append(_LINE)
    return "\n".join(lines)


def stream_transform_yaml(mapping: dict, source: str, window: tuple[int | None, int | None] | None = None,
                          read_before: list[dict] | None = None, timezone: str | None = None,
                          topic_timezones: dict | None = None, inputs: list[str] | None = None,
                          rules: log_detection.UserRules | None = None) -> str:
    """timezone: the zone of log times written without one for this source (vector reads them in the transform's
    timezone; without it, vector.yaml's SADE_LOG_TIMEZONE). inputs: the source components (syslog adds the plaintext
    listeners' check)."""
    body = "\n".join("  " + line for line in
                     stream_vrl(mapping, source, window, read_before, topic_timezones, timezone, rules).splitlines())
    head = "".join(f"  - {i}\n" for i in (inputs or [source]))
    return (
        f"# Generated by backend from ops.log_mapping (source={source}). Do not edit.\n"
        "type: remap\n"
        "inputs:\n"
        f"{head}"
        + (f"timezone: {vrl_string(timezone)}\n" if timezone else "")
        + "drop_on_abort: true\n"
        # dropped messages go to <source>_mapping.dropped with their reason (stream_source.dropped_files)
        "reroute_dropped: true\n"
        "source: |\n"
        f"{body}\n"
    )


def write_stream_transform(mapping: dict, source: str, directory: str,
                           window: tuple[int | None, int | None] | None = None,
                           read_before: list[dict] | None = None, timezone: str | None = None,
                           topic_timezones: dict | None = None, inputs: list[str] | None = None,
                           rules: log_detection.UserRules | None = None) -> Path:
    path = Path(directory) / STREAM_TRANSFORMS[source]
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=f".{source}_mapping.", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(stream_transform_yaml(mapping, source, window, read_before, timezone, topic_timezones, inputs, rules))
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    return path
