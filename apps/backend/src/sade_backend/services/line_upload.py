"""Uploaded log line files: one JSON object per line (Caddy, Traefik and other JSON access logs), nginx and Apache
access log lines, and Caddy's `format console` lines. vector reads them with the Kafka mapping (log_mapping.lines_vrl:
JSON or access log, flattened, then the saved keys of each field).

Before sending, backend sorts out the lines vector would not store, so the screen can say why: a line that is
neither JSON nor an access log, a line with no request in it, a line older than the log retention. These checks
follow the VRL; a line they let through that vector still drops is counted as already stored.
Only the lines leave backend; nothing is written to disk."""
import json
import re
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from sade_backend.services import log_mapping, vector_client

EXTENSIONS = (".json", ".jsonl", ".ndjson", ".log", ".txt")
BATCH_LINES = 2000
SENDERS = 4

ACCESS_LOG = re.compile(log_mapping.ACCESS_LOG)
ANSI = re.compile(r"\x1b\[[0-9;]*m")
# Caddy `format console`: time, level, logger and message separated by tabs, then the other fields as one JSON object.
# The time is Caddy's wall clock (wall_milli), UTC unless time_local is set.
CONSOLE = re.compile(r"^(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\t(?:[^\t{]*\t){1,3}(?P<rest>\{.*\})$")
# Keys that make a line a request or a call (log_mapping._POST_PROCESS "not_http"): with none, vector drops it.
REQUEST_FIELDS = ("http.request.method", "url.path", "destination.address", "trace.id", "span.id")


@dataclass
class Split:
    """The lines to send and the ones left out, by reason."""
    send: list[str] = field(default_factory=list)
    unparsed: int = 0
    not_request: int = 0
    older: int = 0


def console_json(line: str) -> str | None:
    """A Caddy console line as the JSON line `format json` writes: its time becomes `ts` (UTC, Caddy's default)."""
    m = CONSOLE.match(line)
    if not m:
        return None
    try:
        body = json.loads(m.group("rest"))
    except ValueError:
        return None
    if not isinstance(body, dict):
        return None
    stamp = m.group("ts").replace("/", "-", 2).replace(" ", "T") + "Z"
    return json.dumps({"ts": stamp, **body}, ensure_ascii=False)


def read(payload: bytes) -> tuple[list[str], dict]:
    """Non-empty lines and how the file was read ({"encoding", "console_lines"}). Color codes are removed."""
    text, encoding = vector_client.decode(payload)
    lines, console = [], 0
    for raw in text.splitlines():
        line = ANSI.sub("", raw).strip()
        if not line:
            continue
        converted = None if line.startswith("{") else console_json(line)
        if converted is not None:
            console += 1
            line = converted
        lines.append(line)
    return lines, {"encoding": encoding, "console_lines": console}


def _parse(line: str) -> dict | None:
    """The line as vector's parse_lines reads it: a JSON object, or the main parts of an access log line."""
    try:
        value = json.loads(line)
    except ValueError:
        value = None
    if isinstance(value, dict):
        return value
    m = ACCESS_LOG.match(line)
    if not m:
        return None
    return {"@timestamp": m.group("time"), "request": m.group("request"), "client.ip": m.group("client"),
            "http.response.status_code": m.group("status")}


def _unwrap(body: dict) -> dict:
    """A shipper's wrapper (Filebeat "message", Fluent Bit "log") holding a line that parses (log_mapping.UNWRAP)."""
    inner = body.get("message")
    if not isinstance(inner, str):
        inner = body.get("log")
    if isinstance(inner, str):
        parsed = _parse(inner.strip())
        if parsed is not None:
            return {**body, **parsed}
    return body


def flatten(value: dict, prefix: str = "") -> dict:
    """VRL flatten: nested objects become dotted keys; arrays stay values."""
    out = {}
    for key, item in value.items():
        name = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(item, dict) and item:
            out.update(flatten(item, name))
        else:
            out[name] = item
    return out


def _filled(value) -> bool:
    # VRL compact drops null, "", [] and {}
    return value is not None and value != "" and value != [] and value != {}


def _value(flat: dict, rule: dict | None):
    if not rule:
        return None
    if rule.get("kind") == "fixed":
        return rule["value"]
    return next((flat[k] for k in rule.get("keys") or [] if _filled(flat.get(k))), None)


def _is_request(flat: dict, mapping: dict) -> bool:
    # A fixed value (the gateway's upstream for every line) does not make a line a request: vector sets it after this check.
    keyed = {name: rule for name in REQUEST_FIELDS if (rule := mapping.get(name)) and rule.get("kind") != "fixed"}
    if any(_value(flat, rule) is not None for rule in keyed.values()):
        return True
    request = flat.get("request")
    if isinstance(request, str) and len(request.split(" ")) >= 2:
        return True
    return any(k.lower() in ("traceparent", "trace_parent") or k.lower().endswith(".traceparent") for k in flat)


def split(lines: list[str], mapping: dict, days: int, now: float | None = None) -> Split:
    """Sort the lines into those to send and those vector would drop: unparsed, no request, older than `days`."""
    cutoff = (now if now is not None else time.time()) - days * 86400
    out = Split()
    for line in lines:
        body = _parse(line)
        if body is None:
            out.unparsed += 1
            continue
        flat = flatten(_unwrap(body))
        if not _is_request(flat, mapping):
            out.not_request += 1
            continue
        stamp = log_mapping.parse_time(_value(flat, mapping.get("@timestamp")))
        if stamp is not None and stamp < cutoff:
            out.older += 1
            continue
        out.send.append(line)
    return out


def post(url: str, lines: list[str], *, timeout: int = 120) -> None:
    req = urllib.request.Request(url, data="\n".join(lines).encode(), method="POST",
                                 headers={"Content-Type": "text/plain; charset=utf-8"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as res:
            res.read()
    except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
        raise vector_client.VectorUnavailable("vector did not accept the lines") from error


def send(url: str, lines: list[str]) -> int:
    """Each post returns once vector has stored its lines (acknowledgements), so a few go at once."""
    batches = [lines[start:start + BATCH_LINES] for start in range(0, len(lines), BATCH_LINES)]
    with ThreadPoolExecutor(max_workers=SENDERS) as pool:
        list(pool.map(lambda batch: post(url, batch), batches))
    return len(lines)
