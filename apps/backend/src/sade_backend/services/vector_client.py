"""Send validated CSV rows and log lines to Vector in bounded, acknowledged batches.

This sender holds only in-flight batches and writes no plaintext files. The
upload reader handles validation and any encrypted staging before dispatch.
"""
import csv
import io
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import TypeVar

from sade_backend.services import log_detection

BATCH_ROWS = 2000
BATCH_BYTES = 2 * 1024 * 1024
SENDERS = 4
Row = TypeVar("Row", str, dict)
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


def _replica_urls(url: str, variable: str) -> list[str]:
    """The primary plus opt-in hostnames, keeping the service's API, CSV or lines port."""
    replicas = os.getenv(variable, "").strip()
    if not replicas:
        return [url]
    parts = urllib.parse.urlsplit(url)
    if not parts.hostname or parts.username is not None:
        raise VectorUnavailable("invalid primary Vector URL")
    hosts = {parts.hostname.lower()}
    urls = [url]
    for value in replicas.split(","):
        host = value.strip().lower()
        if not re.fullmatch(r"[\w-]+(?:\.[\w-]+)*", host, flags=re.ASCII):
            raise VectorUnavailable(f"expected comma-separated Vector hostnames in {variable}")
        if host not in hosts:
            hosts.add(host)
            authority = host if parts.port is None else f"{host}:{parts.port}"
            urls.append(parts._replace(netloc=authority).geturl())
    return urls


def upload_urls(url: str) -> list[str]:
    return _replica_urls(url, "SADE_VECTOR_UPLOAD_REPLICAS")


def stream_urls(url: str) -> list[str]:
    return _replica_urls(url, "SADE_VECTOR_STREAM_REPLICAS")


def _batches(rows: Iterable[Row], batch_size: int) -> Iterator[list[Row]]:
    """Bound the raw UTF-8 data as well as the row count. A large record stays intact."""
    batch = []
    size = 0
    for row in rows:
        if isinstance(row, str):
            cost = len(row.encode()) + 1
        else:
            # Include repeated CSV keys and some per-cell overhead for short columns.
            cost = sum(len(key.encode()) + len(value.encode()) + 32 for key, value in row.items())
        if batch and size + cost > BATCH_BYTES:
            yield batch
            batch, size = [], 0
        batch.append(row)
        size += cost
        if len(batch) >= batch_size or size >= BATCH_BYTES:
            yield batch
            batch, size = [], 0
    if batch:
        yield batch


def dispatch(url: str, rows: Iterable[Row], publish: Callable[[str, list[Row]], None], *,
             batch_size: int, workers: int) -> int:
    """Round robin without replaying failed batches. Acknowledgements throttle the reader."""
    urls = upload_urls(url)
    window = workers * len(urls)
    pending = deque()
    total = 0
    with ThreadPoolExecutor(max_workers=window) as pool:
        for index, batch in enumerate(_batches(rows, batch_size)):
            # Executor.map eagerly consumes the iterable on Python 3.12/3.13.
            if len(pending) == window:
                pending.popleft().result()
            pending.append(pool.submit(publish, urls[index % len(urls)], batch))
            total += len(batch)
        for future in pending:
            future.result()
    return total


def send(url: str, rows: Iterable[dict], profile: str, body_columns: list[str], access_context: dict | None = None) -> int:
    def publish(target: str, batch: list[dict]) -> None:
        post(target, batch, profile, body_columns, access_context)

    return dispatch(url, rows, publish, batch_size=BATCH_ROWS, workers=SENDERS)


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
    urls = upload_urls(api_url)
    deadline = time.monotonic() + timeout
    while True:
        for url in urls:
            running = components(url)
            if component not in running or any(c != component and c.startswith(prefix) and c.endswith("_mapping")
                                               for c in running):
                break
        else:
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


def streams_healthy(api_url: str) -> bool:
    """A single failed collector makes the stream totals incomplete."""
    try:
        return all(healthy(url) for url in stream_urls(api_url))
    except VectorUnavailable:
        return False
