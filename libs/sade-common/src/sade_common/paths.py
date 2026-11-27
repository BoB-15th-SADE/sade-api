"""API path keys shared by every role (mapping_rules.md chapter 3)."""

import re
from typing import Literal

PathKind = Literal["declared", "observed"]

PARAM = "{}"

_PARAM_IN_SEGMENT = re.compile(r"\{[^/{}]*\}")
# One rule for log analysis (`log_analysis/aggregate.py` path_template) and the Mapper, so API keys match:
#   digits; a UUID; hex of 16+ characters; a 24+ character token that contains a digit;
#   11-09: an upper-case code of 8+ letters and digits with both (product ids such as 0PUK6V6EV0);
#          an 8+ character token with 5+ digits (usr12345), or with 3+ digits and a `-` or `_` (ORD-20261109-0001);
#          digits with separators, 4+ digits (a date 2026-11-09, an address 10.0.0.5);
#          an email address (/users/kim@example.com).
# Words with a few digits stay: v2, oauth2, iso8601, x86_64. Hex alone still needs 16 characters (the 11-06 rule):
# the first two 11-09 rules leave hex-only segments to it.
ID_SEGMENT = re.compile(
    r"^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,}"
    r"|(?=.*\d)[A-Za-z0-9_-]{24,}"
    r"|(?![0-9a-fA-F]+$)(?=[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z])[A-Z0-9]{8,}"
    r"|(?![0-9a-fA-F]+$)(?=(?:[^0-9]*[0-9]){5})[A-Za-z0-9_-]{8,}"
    r"|(?=(?:[^0-9]*[0-9]){3})(?=.*[-_])[A-Za-z0-9_-]{8,}"
    r"|(?=(?:\D*\d){4})\d[\d._:-]*\d"
    r"|[^/@\s]+@[^/@\s]+\.[A-Za-z]{2,})$")


def is_value_segment(segment: str) -> bool:
    """True for a segment that looks like a real value in a log (ID_SEGMENT)."""
    return bool(ID_SEGMENT.match(segment))


def make_path_key(path: str, kind: PathKind) -> str:
    """Comparison key for an API path.

    - Drops the query string (`?` and after).
    - `declared` (code, spec): only `{name}` parameters become `{}`. Fixed segments stay, even digits,
      so `/reports/2024` and `/reports/{year}` are different keys.
    - `observed` (logs): `{name}` and value-looking segments become `{}`: digits, UUID, hex of 16+
      characters, a 24+ character token with a digit (ID_SEGMENT, same as log analysis).
    - The trailing slash is dropped (`/api/orders/` and `/api/orders` are one API); the root `/` stays.
    - Case is kept. The Mapper compares without case only for services named in its settings.

    >>> make_path_key("/reports/2024", "declared")
    '/reports/2024'
    >>> make_path_key("/reports/2024", "observed")
    '/reports/{}'
    """
    if kind not in ("declared", "observed"):
        raise ValueError(f"unknown path kind: {kind!r}")
    path = path.split("?", 1)[0]
    segments = []
    for segment in path.split("/"):
        replaced = _PARAM_IN_SEGMENT.sub(PARAM, segment)
        leftover = replaced.replace(PARAM, "")
        if segment.startswith("{") and segment.endswith("}") and ("{" in leftover or "}" in leftover):
            replaced = PARAM  # one parameter with braces inside, e.g. `{id:\d{3}}`
        if kind == "observed" and is_value_segment(replaced):
            replaced = PARAM
        segment = replaced
        segments.append(segment)
    key = "/".join(segments)
    return key.rstrip("/") or key[:1]
