"""Per-framework policy, as Python tables: how a joined raw path reads, which API a request reaches first, and the
words a person reads when it reaches none. The calculators take a policy; they hold no framework knowledge.

Match priority: every framework uses the rule the Spring linker started with (literal segments beat {variables}, an
exact method beats "*"), so the links found do not change. Only the human-readable reason names the framework; the
issue codes a machine reads (TARGET_API_UNRESOLVED) stay the same.
"""

import re
from dataclasses import dataclass

# framework -> what one declaration is called in that framework
DECLARATION_NOUN = {
    "spring": "Spring MVC mapping",
    "express": "Express route",
    "koa": "Koa route",
    "nestjs": "NestJS route",
    "fastify": "Fastify route",
    "nextjs": "Next.js route",
    "laravel": "Laravel route",
    "symfony": "Symfony route",
    "slim": "Slim route",
    "fastapi": "FastAPI route",
}
GENERIC_NOUN = "API declaration"


@dataclass(frozen=True)
class Wording:
    noun: str

    @property
    def none(self) -> str:
        return f"No supported {self.noun} matches the call" if self.noun == DECLARATION_NOUN["spring"] else \
            f"No {self.noun} matches the call"

    @property
    def several(self) -> str:
        return f"Multiple {self.noun}s match the call"

    @property
    def conditional(self) -> str:
        return f"{self.noun} conditions cannot be confirmed from the call"


def framework_of(api: dict) -> str:
    """Spring APIs carry no framework name; every other analyzer writes its own."""
    return (api.get("code") or {}).get("framework") or "spring"


def wording(apis: list[dict], service_name: str) -> Wording:
    """The words for the target service: its framework's, or neutral ones when it has none or several."""
    frameworks = {framework_of(api) for api in apis if api["service"]["name"] == service_name}
    if len(frameworks) == 1:
        return Wording(DECLARATION_NOUN.get(next(iter(frameworks)), GENERIC_NOUN))
    return Wording(GENERIC_NOUN)



# ---------- link policies (decision 6): whose circumstances a link step follows ----------

@dataclass(frozen=True)
class CallerRule:
    """What the calling framework's own declaration says about the target when the URL has no host."""
    service_name: bool = False        # a name the client's load balancer resolves (OpenFeign name=): a candidate, no API
    property_key: bool = False        # the configuration key the address is read from names the service


@dataclass(frozen=True)
class TargetRule:
    """How the target service's framework is reached."""
    default_port: bool = False        # a URL without a port reaches 80 / 443
    port_key: str | None = None       # the setting read when Compose declares no container port
    ports_required: bool = False      # no known port: the address cannot be checked, so nothing links by it
    full_path: bool = False           # APIs are matched by the full request path (context-path included)
    assumed_port: int | None = None   # no known port: the server default, a link by it is only a candidate


CALLER_RULES = {"spring": CallerRule(service_name=True, property_key=True)}
TARGET_RULES = {"spring": TargetRule(default_port=True, port_key="server.port", ports_required=True, full_path=True),
                # FastAPI (decision G6-1): the uvicorn / gunicorn port of the command, else 8000 as a candidate only
                "python": TargetRule(default_port=True, port_key="uvicorn.port", assumed_port=8000)}
NO_CALLER_RULE, NO_TARGET_RULE = CallerRule(), TargetRule()

# the common rule: which services a host names, and the call to its own service. Decision 6: the Spring rule for every
# framework (Compose resolves a name only to a service key or alias of a shared network; OTEL_SERVICE_NAME is no
# address). "node" stays for the replay of the deleted linking.py (ir/output.py _replay).
COMMON_RULE = "spring"
COMMON_RULES = {
    "spring": "a host is a Compose service key or network alias in the caller's networks; a caller outside Compose "
              "reaches nothing (the reason names the services of that name); a call to its own service is kept",
    "node": "a host is a service name or Compose key anywhere in the scan; a call to its own service is dropped when "
            "another candidate remains",
}
# property-key words too general to name a service (the Spring linker's list)
GENERIC_KEY_PARTS = frozenset({"url", "uri", "base", "host", "endpoint", "address", "api", "client", "clients",
                               "service", "services"})


# ---------- path syntax ----------

def _join(base, tail):
    base = (base or "").strip()
    tail = (tail or "").strip()
    if not tail or tail == "/":
        return base or "/"
    if not base or base == "/":
        return tail if tail.startswith("/") else "/" + tail
    return base.rstrip("/") + "/" + tail.lstrip("/")


def _spring_join(parent, child):
    """Spring keeps a trailing slash a method mapping declares ("/api/article" + "/" serves /api/article/)."""
    if parent is None or child is None:
        return None
    if not parent:
        return child if child.startswith("/") else "/" + child
    joined = parent if not child else parent.rstrip("/") + "/" + child.lstrip("/")
    return joined if joined.startswith(("/", "${")) else "/" + joined


def join(syntax: str, base: str | None, tail: str | None) -> str | None:
    if syntax == "fastapi":             # include_router and APIRouter(prefix=) concatenate, a trailing slash kept
        return None if base is None or tail is None else base + tail
    return _spring_join(base, tail) if syntax.startswith("spring") else _join(base, tail)


# a framework that lists a route whose path it cannot compute, with a null path and an issue; "listed": a row an analyzer
# hands over as it lists it (ir/listed.py, stage 6)
LISTS_UNRESOLVED_PATHS = {"spring", "spring-raw", "listed"}

# a framework whose listed path shows a router prefix from an environment / configuration value with no value as
# `{?NAME}` (fastapi.md F-API-18); the route stays unresolved, and is no link target (it keeps raw None)
SHOWS_PREFIX_HOLES = {"fastapi"}


def _express_templates(raw: str, syntax: str) -> list[str]:
    from sade_code_worker.scan.node.engine.node_express import express_path, group_variants, optional_variants
    major = int(syntax[7:]) if syntax[7:].isdigit() else None
    path, patterns, optional, wildcard, reason = express_path(raw, major)
    if reason:
        return []
    found: list[str] = []
    for graw, gdropped in group_variants(raw):
        gpath, _, goptional, _, greason = express_path(graw, major) if graw != raw else (path, patterns, optional,
                                                                                         wildcard, reason)
        if greason:
            continue
        if gdropped:
            goptional = [item for item in goptional if item not in gdropped]
        for vpath, _, _ in optional_variants(gpath, goptional, middle=major == 4):
            if vpath not in found:
                found.append(vpath)
    return found


def templates(syntax: str, raw: str | None) -> list[str]:
    """The listed path templates of one joined raw path ([] when the framework cannot read it)."""
    if raw is None:
        return []
    if syntax.startswith("express"):
        return _express_templates(raw, syntax)
    if syntax == "spring":              # placeholders resolved in the application's context, as Spring does
        collapsed = re.sub(r"/{2,}", "/", raw)
        return [collapsed if collapsed.startswith("/") else "/" + collapsed] if collapsed else []
    if syntax == "nestjs":              # Nest hands the joined path to Express once: no optional-segment variants
        from sade_code_worker.scan.node.engine.node_express import express_path
        path, *_, reason = express_path(raw)
        return [] if reason else [path]
    return [raw]


def accepts(syntax: str, pattern: dict, raw: str, verb: str) -> bool:
    """A router registered as a route handler (`app.all('/entries*', router)`) passes on only matching requests."""
    if not syntax.startswith("express"):
        return True
    from sade_code_worker.scan.node.engine.node_express import pattern_regex
    method = pattern.get("method")
    if method != "all" and verb not in (str(method).upper(), "*"):
        return False
    rx = pattern_regex(pattern.get("path"))
    return rx is None or rx.match(re.sub(r":([A-Za-z_$][\w$]*)(\([^)]*\))?\??", "x", raw)) is not None
