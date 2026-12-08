"""The one cleaning step the new adapters (FastAPI, Rust) pass every value through before it becomes a fact.

Kept: scheme, host, port, database name or number, path, query keys. Removed: the user name and password of a URL or
DSN, query values, fragments, and token-like text (Bearer tokens, key=value secrets) in messages. Nothing here reads
or writes the existing languages' values.
"""

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REDACTED = "REDACTED"
_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/@\s'\"]*@")
# not a Rust path (auth::base_url, config::token::get): `::` is no pair separator
_SECRET_PAIR = re.compile(r"(?i)(?<!::)\b(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|auth|"
                          r"authorization|requirepass|credentials?)(\s*(?:=|:(?!:))\s*|\s+)(?:bearer\s+|basic\s+)?"
                          r"(\"[^\"]*\"|'[^']*'|[^\s,;&)\"']+)")
_AUTHORITY = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s?#'\"]*")   # scheme://host:port (a host named auth ...)
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}")
_QUERY_VALUE = re.compile(r"([?&][^=&#\s]+=)[^&#\s'\"]*")


def safe_url(text: str | None) -> str | None:
    """A URL or DSN without credentials, query values or fragment; text that is not a URL goes through safe_text."""
    if text is None:
        return None
    try:
        parts = urlsplit(text)
        parts.port                                   # noqa: B018 - raises on a port that is not a number
    except ValueError:
        return safe_text(text)
    if not parts.scheme or not parts.netloc:
        return safe_text(text)
    host = parts.hostname or ""
    netloc = (f"[{host}]" if ":" in host else host) + (f":{parts.port}" if parts.port is not None else "")
    query = urlencode([(key, REDACTED) for key, _ in parse_qsl(parts.query, keep_blank_values=True)], safe="")
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))


def safe_text(text: str | None) -> str | None:
    """Free text (an exception message, a log line) with URL credentials, secret pairs and tokens removed."""
    if text is None:
        return None
    text = _USERINFO.sub(r"\1", text)
    text = _BEARER.sub(lambda match: f"{match.group(1)} {REDACTED}", text)
    authorities = [match.span() for match in _AUTHORITY.finditer(text)]
    text = _SECRET_PAIR.sub(lambda match: match.group(0) if any(start <= match.start() < end
                                                                for start, end in authorities)
                            else f"{match.group(1)}{match.group(2)}{REDACTED}", text)
    return _QUERY_VALUE.sub(lambda match: match.group(1) + REDACTED, text)


_SECRET_NAME = re.compile(r"(?i)pass(word|wd)?|secret|token|api_?key|private_?key|access_?key|credential|"
                          r"(?:^|_)key$")    # STRIPE_KEY, SIGNING_KEY; not MONKEY, KEYBOARD_LAYOUT


def secret_name(name: str) -> bool:
    """A setting name that says its value is a secret."""
    return bool(_SECRET_NAME.search(name))


def safe_env(env: dict) -> dict:
    """{NAME: (value, source)} deployment settings -> {"env:NAME": value} with every value cleaned: a URL loses its
    credentials and query values; any other value of a setting whose name says it is a secret is not kept (REDACTED)."""
    return {"env:" + key: safe_url(value) if value and "://" in value else
            REDACTED if _SECRET_NAME.search(key) else safe_text(value)
            for key, (value, _) in env.items()}


def dsn_parts(text: str | None) -> dict | None:
    """{scheme, host, port, database} of a database URL, never its user or password; None when it is not one."""
    if not text:
        return None
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return None
    if not parts.scheme:
        return None
    database = parts.path.lstrip("/").split("?", 1)[0] or None
    return {"scheme": parts.scheme.split("+", 1)[0].lower(), "host": parts.hostname, "port": port,
            "database": database}


# an issue or a reason quotes code (`dependencies make_guard("S3CR3T") is not read`): its string literals may be secrets
# a setting name does not announce. Kept: a path ("/api/x"); every other quoted literal shows as "…" (review of #165)
# Also f"", b'', r"" and triple quotes; a literal cut off by a shortened text ("sk_live_S) runs to the end of it. Not a
# Rust lifetime (&'static, <'a>).
_QUOTED = re.compile(r"(?<![\w\"'&<])(?:[rRbBuUfF]{1,2}(?=[\"']))?("
                     r'"""(?:[^\\]|\\.)*?(?:"""|$)|'
                     r"'''(?:[^\\]|\\.)*?(?:'''|$)|"
                     r'"(?:[^"\\\n]|\\.)*(?:"|$)|'
                     r"'(?:[^'\\\n]|\\.)*(?:'(?![\w\"'])|$))", re.DOTALL)
_PATH = re.compile(r"/[\w{}./:*-]*")
# a secret written as a pair (token="x", password: x); unlike safe_text, a word after "credential" in a sentence is
# the sentence ("reads a credential or rejects"), not a value
_ISSUE_PAIR = re.compile(r"(?i)(?<!::)\b(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|auth|"
                         r"authorization|requirepass|credentials?)(\s*(?:=|:(?!:))\s*)(?:bearer\s+|basic\s+)?"
                         r"(\"[^\"]*\"|'[^']*'|[^\s,;&)\"']+)")


# the setting keys the code reads (fourth review of #165): os.getenv / os.environ / std::env::var / env! / option_env! /
# dotenv::var, and the env / alias names of a pydantic settings field. Only these literals of an issue stay as names; an
# all-caps literal the code does not read as a key (SK_LIVE_...) is a value like any other
_SETTING_READ = re.compile(r"(?:\bgetenv|\benviron(?:\.get)?|\benv::var(?:_os)?|\bdotenvy?::var|\b(?:option_)?env!)"
                           r"\s*[\[(]\s*[\"']([A-Za-z_][\w.-]*)[\"']")
_SETTING_ALIAS = re.compile(r"\b(?:validation_alias|alias|env)\s*=\s*(?:AliasChoices\s*\(([^)]*)\)|"
                            r"[\"']([A-Za-z_][\w.-]*)[\"'])")
_NAME_LITERAL = re.compile(r"[\"']([A-Za-z_][\w.-]*)[\"']")


def setting_names(files: dict[str, str], ledger=None) -> frozenset[str]:
    """The environment variable names the Python and Rust sources read, and those of the ledger's EnvRef values (a
    pydantic settings field with its env_prefix)."""
    from .facts import EnvRef

    names = set()
    for path, text in files.items():
        if not path.endswith((".py", ".rs")) or not isinstance(text, str):
            continue
        names.update(_SETTING_READ.findall(text))
        if "BaseSettings" in text:
            for choices, alias in _SETTING_ALIAS.findall(text):
                names.update(_NAME_LITERAL.findall(choices) if choices else [alias])
    if ledger is not None:
        facts = [*ledger.calls.values(), *ledger.routes.values(), *ledger.mounts]
        for fact in facts:
            for fragment in [*(getattr(fact, "path", None) or []), *(getattr(fact, "url", None) or []),
                             *(getattr(fact, "base", None) or [])]:
                if isinstance(fragment, EnvRef):
                    names.add(fragment.name)
    return frozenset(names)


def safe_issue(text: str | None, names: frozenset[str] = frozenset()) -> str | None:
    """Issue and reason text of the new adapters: URL credentials, bearer tokens, secret pairs and query values
    removed, then every quoted literal but a path or a setting key of `names` masked."""
    if text is None:
        return None
    text = _USERINFO.sub(r"\1", text)
    text = _BEARER.sub(lambda match: f"{match.group(1)} {REDACTED}", text)
    authorities = [match.span() for match in _AUTHORITY.finditer(text)]
    text = _ISSUE_PAIR.sub(lambda match: match.group(0) if any(start <= match.start() < end
                                                               for start, end in authorities)
                           else f"{match.group(1)}{match.group(2)}{REDACTED}", text)
    text = _QUERY_VALUE.sub(lambda match: match.group(1) + REDACTED, text)
    return _QUOTED.sub(lambda match: _quoted(match, names), text)


def _quoted(match, names: frozenset[str]) -> str:
    """A quoted literal of an issue: a path or a setting key the code reads kept, a URL without its credentials and
    query values, anything else (a prefixed, triple-quoted or cut-off one too) "…"."""
    literal = match.group(1)
    quote = literal[:3] if literal[:3] in ('"""', "'''") else literal[0]
    closed = len(literal) >= 2 * len(quote) and literal.endswith(quote)
    inner = literal[len(quote):len(literal) - len(quote)] if closed else literal[len(quote):]
    if closed and len(quote) == 1 and match.group(0) == literal:
        if _PATH.fullmatch(inner) or inner in names:
            return literal
        if "://" in inner and not re.search(r"\s", inner):
            return quote + safe_url(inner) + quote
    return quote + "…" + (quote if closed else "")


def clean_analysis(analysis, files: dict[str, str]) -> None:
    """The one exit of the FastAPI and Rust analyzers: every issue detail and every reason of a fact (a call's status,
    an Unknown fragment, a route's or mount's status) goes through safe_issue; the setting keys the scanned code
    reads (setting_names) stay readable."""
    from dataclasses import replace

    from .facts import Unknown

    ledger = getattr(analysis, "ir_ledger", None)
    names = setting_names(files, ledger)
    for issues in (analysis.inventory_issues, analysis.flow_issues):
        for issue in issues:
            if isinstance(issue.get("detail"), str):
                issue["detail"] = safe_issue(issue["detail"], names)
    if ledger is None:
        return

    def fragments(items):
        return None if items is None else [replace(item, reason=safe_issue(item.reason, names))
                                           if isinstance(item, Unknown) else item for item in items]

    for fact in [*ledger.calls.values(), *ledger.routes.values(), *ledger.mounts]:
        fact.status.reason = safe_issue(fact.status.reason, names)
        if hasattr(fact, "path"):
            fact.path = fragments(fact.path)
    for call in ledger.calls.values():
        call.url, call.base = fragments(call.url), fragments(call.base)
