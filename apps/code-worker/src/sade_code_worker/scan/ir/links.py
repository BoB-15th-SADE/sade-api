"""Link calculator: Call facts -> the service and the API each request reaches.

The URL comes from the value calculator; its host names a service through the services' Config facts (name, host,
port), as linking.py does: when the service declares ports the URL's port must be one of them, a call to its own
service is dropped only when another candidate remains, and several candidates link nothing. The API is chosen by the
injected match policy (api_matching.match_target_api by default).
"""

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from sade_code_worker.scan.api_matching import match_target_api

from .facts import RESOLVED, UNRESOLVED, Call, Literal
from .values import join_url, resolve


@dataclass
class Target:
    name: str
    hosts: set[str] = field(default_factory=set)
    ports: set[int] = field(default_factory=set)       # empty: any port


@dataclass
class Link:
    call: Call
    url: str | None
    host: str | None
    port: int | None
    path: str | None
    service: str | None = None
    target_api: dict | None = None
    state: str = RESOLVED
    reasons: list[str] = field(default_factory=list)
    ambiguous: bool = False


def endpoint(url: str | None):
    """(scheme, host, port, path) of an absolute http(s) URL; path alone for a relative one."""
    if not url:
        return None, None, None, None
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return None, None, None, None
    if parsed.scheme in ("http", "https") and parsed.hostname:
        return parsed.scheme, parsed.hostname, port, parsed.path or "/"
    if url.startswith("/"):
        return None, None, None, url.split("?", 1)[0]
    return None, None, None, None


def call_url(call, settings: dict):
    """(url, value) of a Call: base address joined, then the client's own path suffix appended."""
    value = resolve(call.url, settings, url=True)
    base = resolve(call.base, settings).text if call.base else None
    url = join_url(base, value.text)
    if url and call.suffix:
        try:
            parsed = urlparse(url)
            url = parsed._replace(path=parsed.path.rstrip("/") + "/" + call.suffix.lstrip("/")).geturl()
        except ValueError:
            url = None
    return url, value


def request_path(call, url: str | None) -> str | None:
    """The request path a Call sends: the URL's own, or, without an origin, the relative address and suffix."""
    if not call.path_known:
        return None
    _, host, _, path = endpoint(url)
    if host is not None or path is not None:
        return path
    relative = "".join(part.text for part in call.url if isinstance(part, Literal)) if all(
        isinstance(part, Literal) for part in call.url) else None
    if relative is not None and not re.match(r"^[a-z][a-z0-9+.-]*:", relative):
        return "/" + (relative.rstrip("/") + call.suffix).lstrip("/")
    return call.suffix if call.suffix.startswith("/") else None


def targets_from(ledger) -> list[Target]:
    found: dict[str, Target] = {}
    for item in ledger.configs:
        target = found.setdefault(item.service, Target(item.service, {item.service.lower()}))
        if item.key == "host" and item.value:
            target.hosts.add(str(item.value).lower())
        elif item.key == "port" and isinstance(item.value, int):
            target.ports.add(item.value)
    return list(found.values())


def link_calls(calls, targets: list[Target], apis: list[dict], settings_of, match=match_target_api) -> list[Link]:
    by_host: dict[str, set[str]] = {}
    ports = {target.name: target.ports for target in targets}
    for target in targets:
        for host in target.hosts:
            by_host.setdefault(host, set()).add(target.name)
    links = []
    for call in calls:
        url, value = call_url(call, settings_of(call.service))
        _, host, port, path = endpoint(url)
        link = Link(call, url, host, port, path if call.path_known else None, state=value.state,
                    reasons=list(value.reasons))
        links.append(link)
        if host is None:
            link.state = UNRESOLVED
            continue
        candidates = set(by_host.get(host.lower(), set()))
        if port is not None:
            candidates = {name for name in candidates if not ports.get(name) or port in ports[name]}
        if call.service in candidates and len(candidates) > 1:
            candidates.discard(call.service)
        if len(candidates) != 1:
            link.ambiguous = len(candidates) > 1
            continue
        link.service = next(iter(candidates))
        target_api, reason = match(call.method, link.path if value.text is not None else None, apis, link.service)
        link.target_api = target_api
        if reason:
            link.reasons.append(reason)
    return links
