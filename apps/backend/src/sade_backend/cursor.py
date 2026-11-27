"""Opaque list cursors (api.md 1장 목록).

A cursor is base64url JSON holding the run, the filters, the sort and the sort values of the last row returned.
It is not signed: editing one only changes which page of your own query you get, and every value goes to SQL
as a parameter.
"""

import base64
import binascii
import json
from dataclasses import dataclass
from typing import Any

VERSION = 1


class InvalidCursor(ValueError):
    """The cursor cannot be read, or belongs to another run, filter or sort."""


@dataclass(frozen=True)
class Cursor:
    run_id: str
    filters: dict[str, Any]
    sort: str
    last: list[Any]


def encode(cursor: Cursor) -> str:
    doc = {"v": VERSION, "run": cursor.run_id, "f": cursor.filters, "s": cursor.sort, "k": cursor.last}
    raw = json.dumps(doc, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode(token: str) -> Cursor:
    try:
        raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
        doc = json.loads(raw.decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, ValueError) as e:
        raise InvalidCursor("cursor cannot be read") from e
    if (
        not isinstance(doc, dict)
        or doc.get("v") != VERSION
        or not isinstance(doc.get("run"), str)
        or not isinstance(doc.get("f"), dict)
        or not isinstance(doc.get("s"), str)
        or not isinstance(doc.get("k"), list)
    ):
        raise InvalidCursor("cursor cannot be read")
    return Cursor(run_id=doc["run"], filters=doc["f"], sort=doc["s"], last=doc["k"])


def check(cursor: Cursor, *, run_id: str, filters: dict[str, Any], sort: str) -> None:
    """Raise InvalidCursor unless the cursor was made for this exact run, filter set and sort."""
    if cursor.run_id != run_id:
        raise InvalidCursor("cursor belongs to another run")
    if cursor.filters != filters or cursor.sort != sort:
        raise InvalidCursor("cursor was made for other filters or sort")
