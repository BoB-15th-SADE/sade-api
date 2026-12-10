"""IR v0: the fact ledger framework adapters write and the shared calculators read.

A fact says what the source declares at one place, never what the scanner concluded from several: a Mount joins a
child router (or a context-path) under a parent, a Route registers a method and a relative path on a router, a Call
sends an HTTP request from a call site, a Config is a deployment setting of a service, a DB is a database access.
Paths and URLs are fragment lists so a value read from the environment or a configuration key stays visible as such.
"""

from dataclasses import dataclass, field
from typing import Union


@dataclass(frozen=True)
class Literal:
    text: str


@dataclass(frozen=True)
class Param:
    """A value only known at request time (`${userId}`, `:id`): a template variable of the path."""
    name: str


@dataclass(frozen=True)
class EnvRef:
    """process.env.NAME / ${NAME}: the value comes from the service's deployment (Config facts); `default` is the
    fallback the source itself gives (`process.env.X || '/v0'`), used only when the deployment does not set it.
    `trims`: what the source cuts off the deployed value, in order: ("end" | "start", text), text "" for whitespace
    (Rust `.trim_end_matches('/')`); applied to the value the deployment sets."""
    name: str
    default: str | None = None
    trims: tuple = ()


@dataclass(frozen=True)
class ConfigRef:
    """A configuration key (`${feign.member.url}`, `server.servlet.context-path`) resolved through Config facts."""
    key: str
    default: str | None = None


@dataclass(frozen=True)
class Unknown:
    reason: str


Fragment = Union[Literal, Param, EnvRef, ConfigRef, Unknown]

RESOLVED, PARTIAL, UNRESOLVED = "resolved", "partial", "unresolved"


@dataclass(frozen=True)
class Location:
    file: str
    line: int | None
    start_byte: int | None = None


@dataclass
class Status:
    state: str = RESOLVED                  # resolved | partial | unresolved
    reason: str | None = None


@dataclass
class Mount:
    """`app.use('/api', router)`, a root application (parent None), or a context-path (kind "context-path"): the
    context-path joins the full request path only, never the service path the inventory lists. A FastAPI root_path
    (kind "root-path", source cli | code) joins neither: the target rule matches a request path carrying it
    (ir/links.py)."""
    id: str
    service: str
    parent: str | None                     # router key; None for a root
    child: str                             # router key
    path: list[Fragment]
    location: Location | None
    kind: str = "router"                   # root | orphan | router | context-path | route-handler | root-path
    conditions: list = field(default_factory=list)
    status: Status = field(default_factory=Status)
    pattern: dict | None = None            # route-handler mounts: {"path": raw pattern, "method": verb}
    syntax: str = "template"               # how policy.join() joins this mount's path to its parent's
    source: str | None = None              # root-path: cli (the server command; "" child: every app) | code


@dataclass
class Route:
    """A method and a path relative to its router. `auth` is the framework's own access judgement per mount chain,
    carried through unchanged (the calculators never read or rewrite it)."""
    id: str
    framework: str
    router: str
    method: str
    path: list[Fragment]
    location: Location
    conditions: list = field(default_factory=list)
    status: Status = field(default_factory=Status)
    auth: dict = field(default_factory=dict)          # chain key -> the framework's access result, as produced
    syntax: str = "template"                          # how policy.templates() reads the joined raw path
    request_conditions: dict = field(default_factory=dict)   # headers= / params= / consumes= a request must meet
    match_kind: str | None = None             # prefix_handler: terminal Express use, not an exact route


@dataclass
class Call:
    """An HTTP request sent at one call site. Kept when its URL is not known: status partial/unresolved + reason."""
    id: str
    service: str
    framework: str
    location: Location
    method: str | None
    url: list[Fragment]
    library: str | None = None
    base: list[Fragment] | None = None                # axios.create({ baseURL }) / got.extend({ prefixUrl })
    status: Status = field(default_factory=Status)
    path_known: bool = True                           # False: a vendor SDK picks the request path, not the code
    suffix: str = ""                                  # a path the client appends to the configured address
    service_hint: str | None = None                   # a service name a load balancer resolves (OpenFeign name=)
    property_key: str | None = None                   # the property the analyzer reads the address from (@Value)
    entry_api: dict | None = None                     # the API whose handler sends it, when the analyzer knows it
    via: list | None = None                           # the analyzer's internal call path to the site
    after_response: bool = False                      # FastAPI BackgroundTasks: sent after the API answered (G5)
    join: str = "append"                              # base + url: append (axios, httpx), or "rfc3986" (aiohttp,
                                                      # Rust Url::join: a leading / replaces the base path)
    conditional: bool = False
    evidence: list[Location] = field(default_factory=list)  # builder and invocation sites, in addition to the send


@dataclass
class Config:
    """A deployment setting of a service: name, host (Compose key), port, env:NAME, or a configuration key."""
    service: str
    key: str
    value: str | int | None
    source: Location | None = None


@dataclass
class DB:
    service: str
    location: Location
    technology: str | None = None
    table: str | None = None
    operation: str | None = None


@dataclass
class Ledger:
    mounts: list[Mount] = field(default_factory=list)
    routes: dict[str, Route] = field(default_factory=dict)
    calls: dict[str, Call] = field(default_factory=dict)
    configs: list[Config] = field(default_factory=list)
    dbs: list[DB] = field(default_factory=list)
    frameworks: set[str] = field(default_factory=set)

    def mount(self, item: Mount) -> None:
        if all(existing.id != item.id for existing in self.mounts):
            self.mounts.append(item)

    def route(self, item: Route) -> Route:
        return self.routes.setdefault(item.id, item)

    def call(self, item: Call) -> Call:
        return self.calls.setdefault(item.id, item)

    def config(self, service: str, key: str, value, source: Location | None = None) -> None:
        self.configs.append(Config(service, key, value, source))

    def settings(self, service: str) -> dict:
        """service -> {key: value}; later facts do not override earlier ones."""
        found: dict = {}
        for item in self.configs:
            if item.service == service:
                found.setdefault(item.key, item.value)
        return found

    def extend(self, other: "Ledger") -> None:
        for item in other.mounts:
            self.mount(item)
        for item in other.routes.values():
            self.route(item)
        for item in other.calls.values():
            self.call(item)
        self.configs.extend(other.configs)
        self.dbs.extend(other.dbs)
        self.frameworks |= other.frameworks
