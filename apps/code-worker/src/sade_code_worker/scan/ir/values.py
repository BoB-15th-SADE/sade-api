"""Value calculator: a fragment list -> text, with how sure it is.

Environment and configuration references are read from the service's Config facts (`env:NAME`, a configuration key);
a source default is used only when the deployment does not set the value, and makes the result partial. A request-time
Param is a `{name}` template variable; in a URL it is allowed only once the path has begun (an unknown scheme or host
leaves the URL unresolved, as the scanners always did).
"""

import re
from dataclasses import dataclass, field

from .facts import PARTIAL, RESOLVED, UNRESOLVED, ConfigRef, EnvRef, Literal, Param, Unknown

_ORIGIN = re.compile(r"^[a-z]+://[^/]+/")
_SEGMENT = re.compile(r"^[^:/?#]+/")          # a relative path's first segment (RFC 3986 4.2: no ":" in it)


@dataclass
class Value:
    text: str | None
    state: str = RESOLVED
    reasons: list[str] = field(default_factory=list)


def resolve(fragments, settings: dict | None = None, *, url: bool = False, relative: bool = False,
            hole: bool = False) -> Value:
    """relative: the URL is joined to a client's base (H-PY-41, H-PY-82), so "rel/{id}" is already in the path.
    hole: an environment or configuration value with no value is written `{?NAME}` (fastapi.md F-API-18), and the
    result stays unresolved; anything else unknown still gives no text."""
    settings = settings or {}
    out: list[str] = []
    state, reasons = RESOLVED, []
    for fragment in fragments:
        if isinstance(fragment, Literal):
            out.append(fragment.text)
        elif isinstance(fragment, (EnvRef, ConfigRef)):
            key = "env:" + fragment.name if isinstance(fragment, EnvRef) else fragment.key
            value = settings.get(key)
            missing = None
            if value is None and key in settings:      # declared, but no single value applies (profiles, conflicts)
                missing = f"{key} has no single value"
            elif value is None and fragment.default is not None:
                value, state = fragment.default, state if state == UNRESOLVED else PARTIAL
                reasons.append(f"{key} is not set by the deployment; the source default is used")
            elif value is None:
                missing = f"{key} is not set"
            if missing and not hole:
                return Value(None, UNRESOLVED, reasons + [missing])
            if missing:
                name = fragment.name if isinstance(fragment, EnvRef) else fragment.key.rpartition(":")[2]
                out.append("{?" + name + "}")
                state = UNRESOLVED
                reasons.append(missing)
                continue
            out.append(trimmed(str(value), getattr(fragment, "trims", ())))
        elif isinstance(fragment, Param):
            so_far = "".join(out)
            if url and not (so_far.startswith("/") or _ORIGIN.match(so_far) or relative and _SEGMENT.match(so_far)):
                return Value(None, UNRESOLVED, reasons + [f"{{{fragment.name}}} comes before the URL path"])
            out.append("{" + fragment.name + "}")
        elif isinstance(fragment, Unknown):
            return Value(None, UNRESOLVED, reasons + [fragment.reason])
    return Value("".join(out), state, reasons)


def trimmed(text: str, trims) -> str:
    """`text` with each (side, pattern) cut repeatedly from its end / start; pattern "" is whitespace."""
    for side, pattern in trims:
        if not pattern:
            text = text.rstrip() if side == "end" else text.lstrip()
            continue
        while text.endswith(pattern) if side == "end" else text.startswith(pattern):
            text = text[:-len(pattern)] if side == "end" else text[len(pattern):]
    return text


def join_url(base: str | None, url: str | None) -> str | None:
    """axios.create({ baseURL }) + a relative request URL."""
    if url is not None and base and not re.match(r"^[a-z]+://", url):
        return base.rstrip("/") + "/" + url.lstrip("/")
    return url
