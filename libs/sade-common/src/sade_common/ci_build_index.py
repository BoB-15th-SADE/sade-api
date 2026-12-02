"""Fingerprint tracked inputs to per-module CI evidence."""

import hashlib
import json


def fingerprint(module: str, objects: dict[str, str | None], context: dict[str, str] | None = None) -> str:
    body = {"module": module, "inputs": objects}
    if context is not None:
        body["context"] = context
    data = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(data.encode("ascii")).hexdigest()
