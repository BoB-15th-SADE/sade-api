"""Path calculator: every listed path of every Route, from the Mount graph.

From each root Mount the graph is walked down router by router (a router already on the chain is not entered again,
and a chain holds at most 13 routers, as the Express walker did). Two paths come out of one chain:
  - the service path: the mounts the service itself declares (the inventory lists this one);
  - the full request path: the context-path Mounts of the root first (what a caller puts in its URL: service links
    and privacy sink targets use this one).
The framework's path syntax (`:id?`, `{id}`) is read only by the policy (policy.templates).
"""

from collections import defaultdict
from dataclasses import dataclass, field

from . import policy
from .facts import RESOLVED, UNRESOLVED, Ledger, Mount, Route
from .values import resolve

MAX_CHAIN = 13


def join(base: str | None, tail: str | None) -> str:
    base = (base or "").strip()
    tail = (tail or "").strip()
    if not tail or tail == "/":
        return base or "/"
    if not base or base == "/":
        return tail if tail.startswith("/") else "/" + tail
    return base.rstrip("/") + "/" + tail.lstrip("/")


@dataclass
class ComputedRoute:
    route: Route
    service: str
    routers: tuple[str, ...]               # router keys from the root to the route's router
    raw: str | None                        # service path in the framework's syntax, None when not computable
    full: str | None                       # full request path (context-path Mounts first)
    listed: bool                           # False under a root the framework does not list (router never mounted)
    state: str = RESOLVED
    reasons: list[str] = field(default_factory=list)
    conditions: list = field(default_factory=list)
    filters: list[dict] = field(default_factory=list)
    prefix: str | None = ""                # the service path of the route's router (None: not known)
    shown: str | None = None               # raw None: the path with `{?NAME}` prefix holes (policy.SHOWS_PREFIX_HOLES)

    @property
    def auth(self):
        """The framework's access result for this chain, as the adapter recorded it (None: not recorded)."""
        return self.route.auth.get(chain_key(self.routers, self.prefix))


def chain_key(routers, prefix) -> str:
    return "|".join(routers) + "@" + (prefix or "")


def compute(ledger: Ledger) -> list[ComputedRoute]:
    below: dict[str, list[Mount]] = defaultdict(list)
    context: dict[tuple[str, str], list[Mount]] = defaultdict(list)
    roots = []
    for mount in ledger.mounts:
        if mount.kind == "context-path":
            context[(mount.service, mount.child)].append(mount)
        elif mount.kind == "root-path":         # no part of either path (ir/links.py reads it)
            continue
        elif mount.parent is None:
            roots.append(mount)
        else:
            below[mount.parent].append(mount)
    on_router: dict[str, list[Route]] = defaultdict(list)
    for route in ledger.routes.values():
        on_router[route.router].append(route)
    found: list[ComputedRoute] = []
    for root in roots:
        settings = ledger.settings(root.service)
        context_path, reasons = "", []          # None: a context-path whose value is not known
        for mount in context.get((root.service, root.child), []):
            value = resolve(mount.path, settings)
            known = value.text is not None and context_path is not None
            context_path = join(context_path, value.text) if known else None
            reasons += value.reasons
        _walk(ledger, below, on_router, root, root.child, "", context_path, (root.child,), list(root.conditions), [],
              RESOLVED, reasons, found)
    return found


def _walk(ledger, below, on_router, root, router, prefix, context_path, routers, conditions, filters, state, reasons,
          found, shown_prefix="") -> None:
    """shown_prefix: the prefix with `{?NAME}` holes, None when even that is not known (it equals prefix when known)."""
    settings = ledger.settings(root.service)
    for route in on_router.get(router, []):
        relative = resolve(route.path, settings)
        raw = (policy.join(route.syntax, prefix, relative.text) if relative.text is not None and prefix is not None
               else None)
        shown = (policy.join(route.syntax, shown_prefix, relative.text)
                 if raw is None and relative.text is not None and shown_prefix is not None else None)
        full = join(context_path, raw) if raw is not None and context_path is not None else None
        worst = UNRESOLVED if raw is None else state if state != RESOLVED else relative.state
        found.append(ComputedRoute(route, root.service, routers, raw, full, root.kind != "orphan", worst,
                                   reasons + relative.reasons, conditions + list(route.conditions), filters,
                                   prefix=prefix, shown=shown))
    for mount in below.get(router, []):
        if mount.child in routers or len(routers) > MAX_CHAIN - 1:
            continue
        if mount.kind == "route-handler":
            # the child router runs without a prefix being stripped; only routes matching the pattern are reachable
            pattern = dict(mount.pattern or {}, path=join(prefix, (mount.pattern or {}).get("path")) if prefix is not None
                           else None)
            _walk(ledger, below, on_router, root, mount.child, prefix, context_path, routers + (mount.child,),
                  conditions + list(mount.conditions), filters + [pattern], state, reasons, found, shown_prefix)
            continue
        # an unknown mount path leaves the paths below it unknown (None): the policy says whether they are listed
        value = resolve(mount.path, settings)
        below_prefix = (policy.join(mount.syntax, prefix, value.text) if value.text is not None and prefix is not None
                        else None)
        holed = value if value.text is not None or mount.syntax not in policy.SHOWS_PREFIX_HOLES else \
            resolve(mount.path, settings, hole=True)
        below_shown = (policy.join(mount.syntax, shown_prefix, holed.text)
                       if holed.text is not None and shown_prefix is not None else None)
        _walk(ledger, below, on_router, root, mount.child, below_prefix, context_path, routers + (mount.child,),
              conditions + list(mount.conditions), filters,
              UNRESOLVED if below_prefix is None else state if value.state == RESOLVED else value.state,
              reasons + value.reasons, found, below_shown)
