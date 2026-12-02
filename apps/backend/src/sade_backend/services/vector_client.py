"""Send uploaded CSV rows to vector. Rows are read in memory and posted in batches; nothing is written to disk."""
import csv
import io
import json
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from sade_backend.services import log_detection

BATCH_ROWS = 2000
SENDERS = 4
# Files exported on Korean Windows (Excel "CSV") are CP949; UTF-8 is tried first because it fails loudly on other bytes.
ENCODINGS = ("utf-8-sig", "cp949")
DELIMITERS = (",", "\t", ";", "|")


class VectorUnavailable(RuntimeError):
    pass


def decode(payload: bytes) -> tuple[str, str]:
    """Text and the encoding that read it."""
    for encoding in ENCODINGS:
        try:
            return payload.decode(encoding), encoding.replace("-sig", "")
        except UnicodeDecodeError:
            continue
    raise ValueError("The file is neither UTF-8 nor CP949 (EUC-KR) text. Save it as CSV UTF-8 and upload again.")


def delimiter(header_line: str) -> str:
    """The separator used most often in the header line outside quotes; a comma when none is found."""
    counts = dict.fromkeys(DELIMITERS, 0)
    quoted = False
    for ch in header_line:
        if ch == '"':
            quoted = not quoted
        elif not quoted and ch in counts:
            counts[ch] += 1
    best = max(DELIMITERS, key=lambda d: counts[d])
    return best if counts[best] else ","


def read_csv(payload: bytes) -> tuple[list[str], list[dict], dict]:
    """Header, rows as {column: value} and how the file was read ({"encoding", "delimiter"}). Blank lines are skipped."""
    text, encoding = decode(payload)
    first = text.split("\n", 1)[0]
    sep = delimiter(first)
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=sep)
    header = next(reader, None)
    if not header or not any(h.strip() for h in header):
        raise ValueError("The first line must be a header with column names.")
    header = [h.strip() for h in header]
    rows = []
    for values in reader:
        if not any(v.strip() for v in values):
            continue
        rows.append({name: value for name, value in zip(header, values) if name})
    return header, rows, {"encoding": encoding, "delimiter": sep}


def lines(rows: list[dict], profile: str, body_columns: list[str], access_context: dict | None = None) -> str:
    """NDJSON for vector: {"row": <columns>, "profile": <which saved mapping reads these columns>,
    "detections": <sorted type codes from the body columns>}."""
    return "\n".join(json.dumps({"row": row, "profile": profile, "detections": log_detection.detect_row(row, body_columns),
                                "priority_evidence": log_detection.priority_row(row, body_columns),
                                **({"access_context": access_context} if access_context else {})},
                                ensure_ascii=False) for row in rows)


def post(url: str, rows: list[dict], profile: str, body_columns: list[str], access_context: dict | None = None, *, timeout: int = 120) -> None:
    body = lines(rows, profile, body_columns, access_context).encode()
    req = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": "application/x-ndjson"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as res:
            res.read()
    except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
        raise VectorUnavailable("vector did not accept the rows") from error


def send(url: str, rows: list[dict], profile: str, body_columns: list[str], access_context: dict | None = None) -> int:
    """Each post returns once vector has stored its rows (acknowledgements), so a few go at once."""
    batches = [rows[start:start + BATCH_ROWS] for start in range(0, len(rows), BATCH_ROWS)]
    with ThreadPoolExecutor(max_workers=SENDERS) as pool:
        list(pool.map(lambda batch: post(url, batch, profile, body_columns, access_context), batches))
    return len(rows)


COMPONENTS = '{ components(first: 500) { edges { node { componentId } } } }'


def components(api_url: str) -> set[str]:
    """IDs of the components vector runs now (its GraphQL API). Raises VectorUnavailable when it does not answer."""
    req = urllib.request.Request(f"{api_url.rstrip('/')}/graphql", data=json.dumps({"query": COMPONENTS}).encode(),
                                 method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as res:
            edges = json.load(res)["data"]["components"]["edges"]
    except (urllib.error.URLError, TimeoutError, ConnectionError, ValueError, KeyError, TypeError) as error:
        raise VectorUnavailable("vector's API did not answer") from error
    return {e["node"]["componentId"] for e in edges}


COUNTS = ('{ components(first: 500) { edges { node { componentId ... on Transform {'
          ' outputs { outputId sentEventsTotal { sentEventsTotal } } metrics { receivedEventsTotal { receivedEventsTotal } } }'
          ' } } } }')


def event_counts(api_url: str) -> dict[str, dict]:
    """{transform ID: {"received": n, "outputs": {output ID: n}}} since vector loaded each transform (its GraphQL API).
    Raises VectorUnavailable when it does not answer."""
    req = urllib.request.Request(f"{api_url.rstrip('/')}/graphql", data=json.dumps({"query": COUNTS}).encode(),
                                 method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as res:
            edges = json.load(res)["data"]["components"]["edges"]
    except (urllib.error.URLError, TimeoutError, ConnectionError, ValueError, KeyError, TypeError) as error:
        raise VectorUnavailable("vector's API did not answer") from error
    out = {}
    for edge in edges:
        node = edge.get("node") or {}
        if "outputs" not in node:
            continue
        received = ((node.get("metrics") or {}).get("receivedEventsTotal") or {}).get("receivedEventsTotal")
        out[node["componentId"]] = {
            "received": int(received or 0),
            "outputs": {o["outputId"]: int((o.get("sentEventsTotal") or {}).get("sentEventsTotal") or 0)
                        for o in node.get("outputs") or []},
        }
    return out


def wait_for_transform(api_url: str, component: str, timeout: float = 30, step: float = 0.5, prefix: str = "csv_") -> bool:
    """True once vector runs `component` and no other transform of its kind (<prefix><hash>_mapping: csv_ for CSV
    rows, lines_ for uploaded lines), so every row sent from now on goes through the rules saved for it. vector
    reloads a changed transform within a second or two."""
    deadline = time.monotonic() + timeout
    while True:
        running = components(api_url)
        others = {c for c in running if c != component and c.startswith(prefix) and c.endswith("_mapping")}
        if component in running and not others:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(step)


def healthy(api_url: str) -> bool:
    try:
        with urllib.request.urlopen(f"{api_url.rstrip('/')}/health", timeout=3) as res:
            return res.status == 200
    except (urllib.error.URLError, TimeoutError, ConnectionError):
        return False
