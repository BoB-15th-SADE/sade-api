"""Syslog and Kafka connections: settings → vector source files, and the few parsed messages kept for the mapping screen.

Before the mapping is applied, vector only sends a handful of messages to backend (nothing is stored in ClickHouse).
Kafka reads with a separate preview consumer group then, so the real group still starts from its own offset.
"""
import collections
import concurrent.futures
import datetime as dt
import ipaddress
import os
import re
import socket
import tempfile
import threading
import time
import zoneinfo
from pathlib import Path
from urllib.parse import urlsplit

from sade_backend.services import kafka_security, log_detection, log_mapping, vector_client

SOURCES = ("syslog", "kafka")
STATES = ("preview", "live")
SAMPLE_KEEP = 50  # parsed and unparsed messages kept for the mapping screen
SYSLOG_PORT = 6514
SYSLOG_CERT_DIR = "/etc/vector-certs"
# Plaintext syslog (TCP and UDP) for networks where senders cannot use TLS (network devices, WAFs). Vector listens on
# this container port only when it is turned on; compose publishes it on SADE_SYSLOG_PLAIN_BIND (127.0.0.1 unless .env
# opens it) and SADE_SYSLOG_PLAIN_PORT.
SYSLOG_PLAIN_PORT = 1514
MAX_ALLOW = 50
BACKEND_SAMPLE_URL = os.environ.get("SADE_BACKEND_INTERNAL_URL", "http://backend:8000") + "/internal/vector/{source}/sample"
BACKEND_DROPPED_URL = os.environ.get("SADE_BACKEND_INTERNAL_URL", "http://backend:8000") + "/internal/vector/{source}/dropped"
# Zone of log times written without one when a source does not set its own (vector.yaml reads SADE_LOG_TIMEZONE too).
DEFAULT_TIMEZONE = os.environ.get("SADE_LOG_TIMEZONE", "Asia/Seoul")
# Why a Kafka or syslog message was not stored. The stream mapping aborts with the first four, the plaintext check
# with not_allowed, normalize with too_old (deploy/vector/transforms/normalize.yaml).
DROP_REASONS = ("unparsed", "not_http", "too_old", "period", "already_read", "not_allowed")
DROPPED_KEEP = 20

HOSTPORT = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})?:\d{1,5}$")
TOPIC = re.compile(r"^[A-Za-z0-9._-]{1,249}$")
GROUP = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

_samples = {s: collections.deque(maxlen=SAMPLE_KEEP) for s in SOURCES}
_last_sample = {s: None for s in SOURCES}
_dropped = {s: collections.deque(maxlen=DROPPED_KEEP) for s in SOURCES}
_lock = threading.Lock()


class SourceError(ValueError):
    pass


def _split(value) -> list[str]:
    if isinstance(value, list):
        items = value
    elif isinstance(value, str):
        items = value.split(",")
    else:
        items = []
    return [str(v).strip() for v in items if str(v).strip()]


def _zone(value, what: str) -> str | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text not in zoneinfo.available_timezones():
        raise SourceError(f"{what} must be a time zone name such as Asia/Seoul or UTC.")
    return text


def _allow_list(value) -> list[str]:
    """Senders allowed on the plaintext ports: IP addresses or networks (10.0.0.0/8)."""
    items = _split(value)
    if not items:
        raise SourceError("Plaintext syslog needs the senders' IP addresses or networks (e.g. 10.0.0.0/8).")
    if len(items) > MAX_ALLOW:
        raise SourceError(f"At most {MAX_ALLOW} sender addresses or networks.")
    clean = []
    for item in items:
        try:
            clean.append(str(ipaddress.ip_network(item, strict=False)))
        except ValueError:
            raise SourceError(f"{item!r} is not an IP address or network.") from None
    return list(dict.fromkeys(clean))


def _plain(value) -> dict | None:
    """{"tcp": bool, "udp": bool, "allow": [CIDR, ...]} when plaintext syslog is on, else None."""
    if not isinstance(value, dict) or not (value.get("tcp") or value.get("udp")):
        return None
    return {"tcp": bool(value.get("tcp")), "udp": bool(value.get("udp")), "allow": _allow_list(value.get("allow"))}


def validate(source: str, conf, need_topics: bool = True) -> dict:
    """need_topics=False for the connection check, which also lists the topics to choose from."""
    if source == "syslog":
        # Syslog cannot be read again: senders push messages once. A period would only drop what arrives.
        if isinstance(conf, dict) and (str(conf.get("period_from") or "").strip() or str(conf.get("period_until") or "").strip()):
            raise SourceError("Syslog has no period: messages are stored as they arrive.")
        clean = {"port": SYSLOG_PORT, "tls": True}
        conf = conf if isinstance(conf, dict) else {}
        if (zone := _zone(conf.get("timezone"), "Time zone")):
            clean["timezone"] = zone
        if (plain := _plain(conf.get("plain"))):
            clean["plain"] = plain
        return clean
    if not isinstance(conf, dict):
        raise SourceError("connection must be an object")
    servers = _split(conf.get("bootstrap_servers"))
    if not servers or len(servers) > 10 or not all(HOSTPORT.match(s) and 0 < int(s.rsplit(":", 1)[1]) < 65536 for s in servers):
        raise SourceError("Bootstrap servers must be host:port, separated by commas.")
    topics = _split(conf.get("topics"))
    if need_topics and not topics:
        raise SourceError("Choose at least one topic.")
    if len(topics) > 20 or not all(TOPIC.match(t) for t in topics):
        raise SourceError("Topics may use letters, numbers, '.', '_' and '-' (20 at most).")
    group = str(conf.get("group_id") or "").strip()
    if not GROUP.match(group):
        raise SourceError("Consumer group may use letters, numbers, '.', '_' and '-'.")
    offset = conf.get("auto_offset_reset") or "earliest"
    if offset not in ("earliest", "latest"):
        raise SourceError("Start from must be earliest or latest.")
    clean = {"bootstrap_servers": servers, "topics": topics, "group_id": group, "auto_offset_reset": offset}
    try:
        # TLS and SASL settings; secret values are handled apart (kafka_security.incoming), never kept here.
        clean.update(kafka_security.settings(conf))
    except kafka_security.SecurityError as exc:
        raise SourceError(str(exc)) from None
    start, end = _point(conf.get("period_from"), "From"), _point(conf.get("period_until"), "Until")
    if start and end and _bounds(end)[1] <= _bounds(start)[0]:
        raise SourceError("The period ends before it starts.")
    if start:
        clean["period_from"] = start
    if end:
        clean["period_until"] = end
    if start or end:
        # A period is about log times, not about when Kafka got the message: read every kept message and filter.
        # With "latest" an until-only period would skip every message already in Kafka.
        clean["auto_offset_reset"] = "earliest"
    if (zone := _zone(conf.get("timezone"), "Time zone")):
        clean["timezone"] = zone
    zones = conf.get("topic_timezones") or {}
    if not isinstance(zones, dict) or len(zones) > 20:
        raise SourceError("Time zones per topic must name at most 20 topics.")
    topic_zones = {}
    for topic, zone in zones.items():
        if not isinstance(topic, str) or not TOPIC.match(topic):
            raise SourceError("Time zones per topic: topic names may use letters, numbers, '.', '_' and '-'.")
        if (z := _zone(zone, f"Time zone of topic {topic}")):
            topic_zones[topic] = z
    if topic_zones:
        clean["topic_timezones"] = topic_zones
    return clean


# ── period: Korean time (UTC+9, no daylight saving), a whole day or a minute ──
# "2026-11-07" is the whole day; "2026-11-07T10:30" is that minute. Both sides include what they name, so
# until "2026-11-08" ends at the next midnight and until "2026-11-08T09:00" ends at 09:01.

KST = dt.timezone(dt.timedelta(hours=9), "KST")
PERIOD = re.compile(r"^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}):(\d{2})(?::\d{2})?)?$")


def _point(value, what: str) -> str | None:
    """A period side as stored: "YYYY-MM-DD" or "YYYY-MM-DDTHH:MM" (seconds dropped)."""
    text = str(value or "").strip()
    if not text:
        return None
    m = PERIOD.match(text)
    try:
        if not m:
            raise ValueError
        day = dt.date.fromisoformat(m.group(1))
        if m.group(2) is None:
            return day.isoformat()
        stamp = dt.datetime.combine(day, dt.time(int(m.group(2)), int(m.group(3))))
        return stamp.strftime("%Y-%m-%dT%H:%M")
    except ValueError:
        raise SourceError(f"{what} must be a date (YYYY-MM-DD) or a date and time (YYYY-MM-DDTHH:MM).") from None


def _bounds(point: str) -> tuple[int, int]:
    """[start, end) in epoch milliseconds of what one stored side names (a day or a minute)."""
    if "T" in point:
        start = dt.datetime.strptime(point, "%Y-%m-%dT%H:%M").replace(tzinfo=KST)
        end = start + dt.timedelta(minutes=1)
    else:
        start = dt.datetime.combine(dt.date.fromisoformat(point), dt.time(0), KST)
        end = start + dt.timedelta(days=1)
    return int(start.timestamp() * 1000), int(end.timestamp() * 1000)


def period_window(conf: dict) -> tuple[int | None, int | None]:
    """[start of from, end of until) in epoch milliseconds; None where the side is open."""
    start, end = conf.get("period_from"), conf.get("period_until")
    return (_bounds(start)[0] if start else None, _bounds(end)[1] if end else None)


def live_group(conf: dict) -> str:
    """Each period reads with its own group. The same period resumes where it stopped; a new period starts over,
    so messages a previous period skipped are read again. "2026-11-07T10:30" → "20261107T1030" (no ':' in a group)."""
    start, end = conf.get("period_from"), conf.get("period_until")
    if not (start or end):
        return conf["group_id"]
    def part(point):
        return point.replace("-", "").replace(":", "")
    return f"{conf['group_id']}-period-{part(start) if start else 'start'}-{part(end) if end else 'open'}"


def reach(servers: list[str], timeout: float = 3.0) -> list[dict]:
    """TCP check of each broker, all at once. It proves the address answers, not that the topic exists; samples prove that."""
    def one(server: str) -> dict:
        host, port = server.rsplit(":", 1)
        try:
            with socket.create_connection((host, int(port)), timeout=timeout):
                return {"server": server, "ok": True}
        except socket.gaierror:
            return {"server": server, "ok": False, "error": "Host name not found"}
        except TimeoutError:
            return {"server": server, "ok": False, "error": f"No answer within {timeout:g} s"}
        except OSError as exc:
            return {"server": server, "ok": False, "error": exc.strerror or exc.__class__.__name__}

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(servers) or 1) as pool:
        return list(pool.map(one, servers))


# ── samples ──

def add_samples(source: str, events: list) -> int:
    now = time.time()
    kept = 0
    with _lock:
        for event in events:
            if isinstance(event, dict):
                event["received_at"] = now
                _samples[source].append(event)
                kept += 1
        if kept:
            _last_sample[source] = now
    return kept


def samples(source: str) -> tuple[list, float | None]:
    with _lock:
        return list(reversed(_samples[source])), _last_sample[source]


def clear_samples(source: str) -> None:
    with _lock:
        _samples[source].clear()
        _last_sample[source] = None
        _dropped[source].clear()


def add_dropped(source: str, events: list) -> int:
    """Examples of messages that were not stored ({"reason", "text"}, masked inside vector), newest kept."""
    now = time.time()
    kept = 0
    with _lock:
        for event in events:
            if isinstance(event, dict) and event.get("reason") in DROP_REASONS:
                _dropped[source].append({"reason": event["reason"], "text": str(event.get("text") or "")[:300],
                                         "received_at": now})
                kept += 1
    return kept


def dropped_samples(source: str) -> list:
    with _lock:
        return list(reversed(_dropped[source]))


# ── vector files ──

def _q(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def plain_files(conf: dict) -> dict[Path, str]:
    """Plaintext syslog listeners and the check they go through ({} when off). TCP refuses other senders
    (permit_origin); vector 0.43 accepts permit_origin for UDP but does not apply it, so syslog_plain_check drops
    messages from other addresses for both (counted as not_allowed)."""
    plain = conf.get("plain") if isinstance(conf, dict) else None
    if not plain:
        return {}
    head = "# Generated by backend from ops.log_source (source=syslog, plaintext). Do not edit.\n"
    allow = plain["allow"]
    files: dict[Path, str] = {}
    inputs = []
    for mode in ("tcp", "udp"):
        if not plain.get(mode):
            continue
        name = f"syslog_plain_{mode}"
        inputs.append(name)
        files[Path("sources") / f"{name}.yaml"] = head + (
            "type: syslog\n"
            f"mode: {mode}\n"
            f"address: 0.0.0.0:{SYSLOG_PLAIN_PORT}\n"
            + ("permit_origin:\n" + "".join(f"  - {_q(a)}\n" for a in allow) if mode == "tcp" else "")
        )
    test = " || ".join(f"(ip_cidr_contains({_q(a)}, ip) ?? false)" for a in allow)
    files[Path("transforms") / "syslog_plain_check.yaml"] = head + (
        "type: remap\n"
        "inputs:\n" + "".join(f"  - {i}\n" for i in inputs)
        + "drop_on_abort: true\n"
        "reroute_dropped: true\n"
        "source: |\n"
        '  ip = to_string(.source_ip) ?? ""\n'
        f'  if !({test}) {{ abort "not_allowed" }}\n'
    )
    return files


def stream_inputs(source: str, conf: dict) -> list[str]:
    """The components the mapping and the samples read: the source, and for syslog the plaintext check when on."""
    return [source] + (["syslog_plain_check"] if source == "syslog" and plain_files(conf) else [])


def source_yaml(source: str, conf: dict, state: str) -> str:
    head = f"# Generated by backend from ops.log_source (source={source}, state={state}). Do not edit.\n"
    if source == "syslog":
        return head + (
            "type: syslog\n"
            "mode: tcp\n"
            f"address: 0.0.0.0:{SYSLOG_PORT}\n"
            "tls:\n"
            "  enabled: true\n"
            f"  crt_file: {SYSLOG_CERT_DIR}/server.crt\n"
            f"  key_file: {SYSLOG_CERT_DIR}/server.key\n"
        )
    # Samples live in backend memory only. Vector commits offsets even with auto commit off (on shutdown), so the
    # preview reads with a new group on every write: each connect and each backend start reads from the start again.
    # The real group is untouched. Kafka drops the empty preview groups after offsets.retention.minutes (7 days by default).
    group = live_group(conf) if state == "live" else f"{conf['group_id']}-preview-{int(time.time())}"
    topics = "".join(f"  - {_q(t)}\n" for t in conf["topics"])
    return head + (
        "type: kafka\n"
        f"bootstrap_servers: {_q(','.join(conf['bootstrap_servers']))}\n"
        f"group_id: {_q(group)}\n"
        f"topics:\n{topics}"
        f"auto_offset_reset: {conf['auto_offset_reset']}\n"
    ) + kafka_security.vector_yaml(conf)


# Samples go from vector to backend memory and the mapping screen, so sensitive values are hidden inside vector,
# before they leave it: values of keys whose name says what they hold (body, token, cookie, ...) become "<masked>",
# and tokens, secrets written as name=value or as JSON, cookie lines, e-mail addresses, card, phone and resident
# numbers inside any other value (strings, lists, numbers) or an unparsed message become "[REDACTED]". Only these
# known forms are found. Stored rows are masked separately (transforms/mask.yaml).
# Key names (lower case, the whole flattened path such as "req.headers.authorization"). session, card, ssn and rrn
# must stand as a word or end the name, so sessionCount, discard, className or currNum are not hidden.
SENSITIVE_KEY = (r"body|token|authorization|cookie|passw|secret|credential|private[-_]?key|api[-_]?key|sessionid"
                 r"|(?:^|[._-])session(?:[-_]?id)?$|e-?mail|phone|mobile|credit[-_]?card|card[-_]?(?:no|num)"
                 r"|(?:^|[^a-z])card|(?:^|[^a-z])ssn(?:[^a-z]|$)|jumin|(?:^|[^a-z])rrn(?:[^a-z]|$)")
# Names whose value is a secret when the name ENDS with them (access_token, X-Auth-Token, JSESSIONID, privateKey),
# so author=, Authentication: or sessionCount= are left alone.
_SECRET_NAME = (r"(?:token|passw(?:or)?d|pwd|secret|credentials?|(?:api|secret|private|access)[_-]?key|session(?:id)?"
                r"|authorization|auth[_-]?(?:token|key))")
SENSITIVE_VALUES = ", ".join([
    r"r'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*'",  # JWT
    r"r'(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]+'",
    # name=value and name: value (access_token=, id_token=, JSESSIONID=, X-Auth-Token:)
    rf"r'(?i)[A-Za-z0-9_.-]*{_SECRET_NAME}\s*[=:]\s*[^\s&,;\x22]+'",
    # the same as JSON text, with a text or number value ("token": "...", "privateKey": "...", "token": 123)
    rf"r'(?i)\x22[^\x22]*{_SECRET_NAME}\x22\s*:\s*(?:\x22[^\x22]*\x22|-?[0-9][0-9.]*)'",
    # a header list: {"name": "Authorization", "value": "..."}, {"key": "X-Api-Key", "val": "..."}
    r"r'(?i)\x22(?:name|key|header|field)\x22\s*:\s*\x22[^\x22]*(?:authorization|cookie|token|secret|passw|api[_-]?key|credential)[^\x22]*\x22\s*,\s*\x22(?:value|val|v)\x22\s*:\s*\x22[^\x22]*\x22'",
    r"r'(?i)\b(?:set-)?cookie\s*:\s*[^\n]+'",  # a whole Cookie / Set-Cookie header line
    r"r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'",  # e-mail
    # Card numbers as cards start (3 to 6), so IDs made only of digits (span IDs, order numbers) are left alone.
    r"r'\b[3-6]\d{3}(?:[ -]?\d{4}){3}\b'",
    r"r'\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b'",
    r"r'\b01[016789][- ]?\d{3,4}[- ]?\d{4}\b'",  # Korean mobile numbers
    # Korean resident registration numbers: a real birth date first, so epoch milliseconds are left alone.
    r"r'\b\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])-?[1-4]\d{6}\b'",
])


# Same body parsing as the mapping transform.
def sample_vrl(source: str) -> str:
    envelope = ('env = {"hostname": .hostname, "appname": .appname, "severity": .severity}' if source == "syslog"
                else 'env = {"topic": .topic, "partition": .partition, "offset": .offset}')
    return "\n".join([
        envelope,
        'msg = strip_whitespace(to_string(.message) ?? "")',
        *log_mapping.parse_lines("msg", "b"),
        'fmt = "unparsed"',
        "fj, fjerr = parse_json(msg)",
        'if fjerr == null && is_object(fj) { fmt = "json" } else if is_object(b) {',
        '  fmt = "access log"',
        "}",
        # The shipper's envelope is opened as the mapping transform opens it, so the fields to map are shown.
        *log_mapping.UNWRAP,
        'if line != msg { fmt = fmt + " (message)" }',
        'out = {"format": fmt, "envelope": compact(env)}',
        "if is_object(b) {",
        "  safe = {}",
        "  for_each(flatten(object!(b))) -> |k, v| {",
        "    val = v",
        f"    if match(downcase(k), r'{SENSITIVE_KEY}') {{",
        '      val = "<masked>"',
        "    } else if is_string(v) {",
        # Masked before cutting, so no piece of a token is left at the cut.
        f"      val = redact(string!(v), filters: [{SENSITIVE_VALUES}])",
        "      if strlen(val) > 120 { val = slice!(val, 0, 120) + \"…\" }",
        # flatten does not go into lists: a list (of strings or of objects) is shown as its JSON text, redacted.
        "    } else if is_array(v) || is_object(v) {",
        f"      val = redact(encode_json(v), filters: [{SENSITIVE_VALUES}])",
        "      if strlen(val) > 120 { val = slice!(val, 0, 120) + \"…\" }",
        # a number can be a card or phone number too
        "    } else if is_integer(v) || is_float(v) {",
        '      s = to_string(v) ?? ""',
        f"      if redact(s, filters: [{SENSITIVE_VALUES}]) != s {{ val = \"[REDACTED]\" }}",
        "    }",
        "    safe = set!(safe, [k], val)",
        "  }",
        "  out.fields = safe",
        "} else {",
        f"  text = redact(msg, filters: [{SENSITIVE_VALUES}])",
        '  out.text = if strlen(text) > 160 { slice!(text, 0, 160) + "…" } else { text }',
        "}",
        ". = out",
    ])


def _indent(text: str) -> str:
    return "\n".join("  " + line if line else "" for line in text.splitlines())


def sample_files(source: str, conf: dict | None = None) -> dict[Path, str]:
    head = f"# Generated by backend (source={source}). A few parsed messages for the mapping screen. Do not edit.\n"
    inputs = "".join(f"  - {i}\n" for i in stream_inputs(source, conf or {}))
    return {
        Path("transforms") / f"{source}_sample_rate.yaml": head + (
            "type: throttle\n"
            f"inputs:\n{inputs}"
            # A topic read from the start arrives in one burst: let a whole screenful through, then at most that
            # many every 10 seconds.
            f"threshold: {SAMPLE_KEEP}\n"
            "window_secs: 10\n"
        ),
        Path("transforms") / f"{source}_sample.yaml": head + (
            "type: remap\n"
            f"inputs:\n  - {source}_sample_rate\n"
            f"source: |\n{_indent(sample_vrl(source))}\n"
        ),
        Path("sinks") / f"{source}_sample_out.yaml": head + (
            "type: http\n"
            f"inputs:\n  - {source}_sample\n"
            f"uri: {BACKEND_SAMPLE_URL.format(source=source)}\n"
            "method: post\n"
            "encoding:\n  codec: json\n"
            f"batch:\n  max_events: {SAMPLE_KEEP}\n  timeout_secs: 1\n"
        ),
    }


# ── messages that were not stored: counted by reason, a few examples for Log Sources ──
# <source>_mapping.dropped (reason in metadata) → <source>_dropped, one route per reason; normalize.dropped rows of this
# source → <source>_too_old. backend reads each output's count from vector's API (vector_client.stream_counts) and
# keeps the examples vector posts to /internal/vector/<source>/dropped.

def dropped_reasons(source: str, conf: dict) -> list[str]:
    reasons = ["unparsed", "not_http"]
    if source == "kafka":
        reasons += ["period", "already_read"]
    return reasons


def dropped_files(source: str, conf: dict) -> dict[Path, str]:
    head = f"# Generated by backend (source={source}). Messages that were not stored, by reason. Do not edit.\n"
    reasons = dropped_reasons(source, conf)
    plain = source == "syslog" and bool(plain_files(conf))
    routes = "".join(f'  {r}: .metadata.dropped.message == "{r}"\n' for r in reasons + (["not_allowed"] if plain else []))
    outputs = [f"{source}_dropped.{r}" for r in reasons + (["not_allowed"] if plain else [])] + [f"{source}_too_old"]
    return {
        Path("transforms") / f"{source}_dropped.yaml": head + (
            "type: route\n"
            f"inputs:\n  - {source}_mapping.dropped\n" + ("  - syslog_plain_check.dropped\n" if plain else "")
            + "reroute_unmatched: false\n"
            f"route:\n{routes}"
        ),
        Path("transforms") / f"{source}_too_old.yaml": head + (
            "type: filter\n"
            "inputs:\n  - normalize.dropped\n"
            f'condition: \'."log.source" == "{source}"\'\n'
        ),
        Path("transforms") / f"{source}_dropped_rate.yaml": head + (
            "type: throttle\n"
            "inputs:\n" + "".join(f"  - {o}\n" for o in outputs)
            + f"threshold: {DROPPED_KEEP}\n"
            "window_secs: 60\n"
        ),
        Path("transforms") / f"{source}_dropped_sample.yaml": head + (
            "type: remap\n"
            f"inputs:\n  - {source}_dropped_rate\n"
            f"source: |\n{_indent(dropped_vrl())}\n"
        ),
        Path("sinks") / f"{source}_dropped_out.yaml": head + (
            "type: http\n"
            f"inputs:\n  - {source}_dropped_sample\n"
            f"uri: {BACKEND_DROPPED_URL.format(source=source)}\n"
            "method: post\n"
            "encoding:\n  codec: json\n"
            f"batch:\n  max_events: {DROPPED_KEEP}\n  timeout_secs: 2\n"
        ),
    }


def dropped_vrl() -> str:
    """An example for the screen: the reason and the message, masked like the samples. A row dropped by normalize is
    already mapped: its fields are shown instead of the message."""
    return "\n".join([
        'reason = to_string(.metadata.dropped.message) ?? "unparsed"',
        "text = .message",
        "if !is_string(text) {",
        '  text = encode_json(compact(remove!(remove!(., ["metadata"]), ["sade.line"])))',
        "}",
        f"text = redact(string!(text), filters: [{SENSITIVE_VALUES}])",
        'if strlen(text) > 300 { text = slice!(text, 0, 300) + "…" }',
        '. = {"reason": reason, "text": text}',
    ])


def _write(directory: str, rel: Path, text: str) -> None:
    path = Path(directory) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=f".{path.stem}.", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def _remove(directory: str, rels) -> None:
    for rel in rels:
        path = Path(directory) / rel
        if path.exists():
            path.unlink()


_FULL_PLAIN = {"plain": {"tcp": True, "udp": True, "allow": ["0.0.0.0/0"]}}
_SPLIT = Path("transforms/syslog_split.yaml")
_RELAY = Path("sinks/syslog_relay.yaml")
_RELAY_TLS = """tls:
  enabled: true
  ca_file: /etc/vector-relay/server.crt
  crt_file: /etc/vector-relay/server.crt
  key_file: /etc/vector-relay/server.key
  verify_certificate: true
"""


def _stream_replica(directory: str) -> tuple[str, str] | None:
    """Only the two-collector profile enables stream forwarding. Upload-only deployments stay independent."""
    urls = vector_client.stream_urls(os.environ.get("SADE_VECTOR_API_URL", "http://vector:8686"))
    if len(urls) == 1:
        return None
    replica_dir = os.environ.get("SADE_VECTOR_UPLOAD_MAPPING_DIR")
    if len(urls) != 2 or not replica_dir or Path(replica_dir).resolve() == Path(directory).resolve():
        raise RuntimeError("Stream scaling requires one extra Vector with a separate mapping directory")
    host = urlsplit(urls[1]).hostname
    if not host:
        raise RuntimeError("Missing Vector stream replica hostname")
    return host, replica_dir


def mapping_directories(directory: str) -> list[Path]:
    replica = _stream_replica(directory)
    return [Path(directory), Path(replica[1])] if replica else [Path(directory)]


def _syslog_split(directory: str, conf: dict, host: str) -> None:
    # A single long-lived TCP connection can feed both workers. Evaluate the coin flip ONCE:
    # the only two outputs are "relay" and its complement. Plain senders have already passed the IP check.
    inputs = "".join(f"  - {i}\n" for i in stream_inputs("syslog", conf))
    _write(directory, _SPLIT, (
        "type: route\n"
        f"inputs:\n{inputs}"
        "reroute_unmatched: true\n"
        "route:\n"
        "  relay: 'random_int(0, 2) == 1'\n"
    ))
    # The native Vector protocol preserves the parsed header timestamp and envelope. The relay carries
    # unmasked events, so authenticate both endpoints and keep pending events in bounded memory.
    _write(directory, _RELAY, (
        "type: vector\n"
        "inputs: [syslog_split.relay]\n"
        f'address: "https://{host}:6000"\n'
        "batch:\n  max_events: 1000\n  timeout_secs: 0.2\n"
        "buffer:\n  type: memory\n  max_events: 4096\n  when_full: block\n"
        + _RELAY_TLS
    ))


def _all_files(source: str) -> list[Path]:
    """Every managed path, in removal order (readers before their inputs)."""
    full = _FULL_PLAIN if source == "syslog" else {}
    relay = [_RELAY, _SPLIT] if source == "syslog" else []
    return [*reversed(list(dropped_files(source, full))), log_mapping.STREAM_TRANSFORMS[source],
            *reversed(list(sample_files(source))), *relay,
            *reversed(list(plain_files(full))), Path("sources") / f"{source}.yaml"]


def write_files(source: str, conf: dict, state: str, mapping: dict | None, directory: str,
                read_before: list[dict] | None = None, rules: log_detection.UserRules | None = None) -> None:
    """Set up preview samples and, when live, mapping → normalize → ClickHouse and drop counters.
    Kafka consumers share one group. Only the primary accepts external Syslog and samples it.
    read_before (Kafka): what earlier groups already stored, so a new period does not store it again.
    rules: the Data Types ruleset the transform's sade.detections applies (log_detection.saved_rules); None = built-in."""
    replica = _stream_replica(directory)
    # Generate once so even a preview created across a clock tick shares a single Kafka consumer group.
    listener = source_yaml(source, conf, state)
    relay_host = None
    if replica:
        host, replica_dir = replica
        if source == "kafka":
            _write_pipeline(source, conf, state, mapping, replica_dir, read_before, rules, listener)
        elif state == "live":
            relay_host = host
            # No public listener or duplicate samples on this worker. Only accept the mutual-TLS relay.
            relay = "type: vector\naddress: 0.0.0.0:6000\n" + _RELAY_TLS
            _write_pipeline(source, conf, state, mapping, replica_dir, read_before, rules, relay, receiver=True)
    _write_pipeline(source, conf, state, mapping, directory, read_before, rules, listener, relay_host=relay_host)
    if replica and source == "syslog" and state != "live":
        _remove(replica[1], _all_files(source))


def _write_pipeline(source: str, conf: dict, state: str, mapping: dict | None, directory: str,
                    read_before: list[dict] | None, rules: log_detection.UserRules | None, listener: str,
                    *, receiver: bool = False, relay_host: str | None = None) -> None:
    if receiver:
        conf = {k: v for k, v in conf.items() if k != "plain"}
    # Kafka passwords: the secret backend is written before the source that names it (SECRET[...]) and removed only
    # after a source that no longer names it.
    backend = Path(directory) / kafka_security.BACKEND_FILE
    if source == "kafka" and kafka_security.needs_backend(conf):
        _write(directory, kafka_security.BACKEND_FILE, kafka_security.backend_yaml())
    source_path = Path("sources") / f"{source}.yaml"
    if source == "syslog" and not receiver:
        _write(directory, source_path, listener)
    plain = plain_files(conf) if source == "syslog" else {}
    for rel, text in plain.items():
        _write(directory, rel, text)
    if not receiver:
        for rel, text in sample_files(source, conf).items():
            _write(directory, rel, text)
    inputs = stream_inputs(source, conf)
    if relay_host:
        _syslog_split(directory, conf, relay_host)
        inputs = ["syslog_split._unmatched"]
    dropped = dropped_files(source, conf)
    if state == "live":
        log_mapping.write_stream_transform(
            mapping or log_mapping.default_stream_mapping(), source, directory,
            period_window(conf) if source == "kafka" else None, read_before if source == "kafka" else None,
            conf.get("timezone") or DEFAULT_TIMEZONE, conf.get("topic_timezones") if source == "kafka" else None,
            inputs, rules)
        for rel, text in dropped.items():
            _write(directory, rel, text)
    else:
        _remove(directory, [*reversed(list(dropped)), log_mapping.STREAM_TRANSFORMS[source]])
    if source == "kafka" or receiver:
        # Install a new consumer only after preparing its mapping. Preview must never use the live mapping.
        _write(directory, source_path, listener)
    if source == "kafka" and not kafka_security.needs_backend(conf) and backend.exists():
        backend.unlink()
    if source == "syslog":
        if not relay_host:
            _remove(directory, [_RELAY, _SPLIT])
        # a plaintext listener turned off goes after everything that read it was rewritten
        _remove(directory, [rel for rel in reversed(list(plain_files(_FULL_PLAIN))) if rel not in plain])


def remove_files(source: str, directory: str) -> None:
    """Generated files only, readers first so nothing is left without an input."""
    for target in mapping_directories(directory):
        _remove(str(target), _all_files(source))
        if source == "kafka":
            _remove(str(target), [kafka_security.BACKEND_FILE])  # after the source that reads it
