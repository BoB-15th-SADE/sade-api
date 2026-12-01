"""One naming rule for every language: which name a code service shows, and the other names it goes by.

A running program has several names: the one its telemetry reports (OTEL_SERVICE_NAME), the one the deployment gives it
(the Compose service key, other services call it by), the one written in the code (spring.application.name,
nest-cli.json project, package.json name), and its folder. The shown name is the first of those that is declared, in
that order, so a Spring module and a Node package with the same Compose file are named the same way. Every other
declared name (container_name and hostname included) is kept as an alias: logs and callers may use any of them.
Names are read as written; nothing is guessed.
"""

import re
from dataclasses import dataclass

from .compose_config import ComposeService

ORDER = ("otel", "compose_key", "app_name", "folder")
_DEFAULT = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}")


@dataclass(frozen=True)
class NameCandidate:
    name: str
    kind: str                      # otel | compose_key | container_name | hostname | app_name | folder
    source: dict | None = None     # {"file", "line"} where it is declared

    def as_json(self) -> dict:
        row = {"name": self.name, "kind": self.kind}
        if self.source and self.source.get("file"):
            row["source"] = {"file": self.source["file"], "line": self.source.get("line")}
        return row


def literal(value) -> str | None:
    """A Compose value as written, with `${VAR:-default}` read as its default; None when a variable has no default."""
    if not isinstance(value, str):
        return None
    value = _DEFAULT.sub(lambda match: match.group(1), value).strip()
    if not value or "$" in value:
        return None
    return value


def deployment_candidates(service: ComposeService | None) -> list[NameCandidate]:
    if service is None:
        return []
    source = {"file": service.file, "line": service.line}
    found = []
    otel = literal(service.environment.get("OTEL_SERVICE_NAME"))
    if otel:
        origin = service.env_sources.get("OTEL_SERVICE_NAME", (service.file, service.line))
        found.append(NameCandidate(otel, "otel", {"file": origin[0], "line": origin[1]}))
    found.append(NameCandidate(service.key, "compose_key", source))
    for kind in ("container_name", "hostname"):
        value = literal(getattr(service, kind, None))
        if value:
            found.append(NameCandidate(value, kind, source))
    return found


def choose(candidates: list[NameCandidate]) -> NameCandidate | None:
    """The shown name: the first declared kind in ORDER (container_name and hostname are aliases only)."""
    for kind in ORDER:
        for candidate in candidates:
            if candidate.kind == kind:
                return candidate
    return None


def aliases(chosen: str, candidates: list[NameCandidate]) -> list[dict]:
    """Every other declared name, once, in a stable order. A folder name is not one: folders like `api` or `server`
    are too common to stand for one program."""
    seen, rows = {chosen}, []
    for candidate in sorted(candidates, key=lambda c: (c.kind, c.name)):
        if candidate.kind != "folder" and candidate.name not in seen:
            seen.add(candidate.name)
            rows.append(candidate.as_json())
    return rows
