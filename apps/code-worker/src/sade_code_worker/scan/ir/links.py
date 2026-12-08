"""Link calculator: Call facts -> the service and the API each request reaches.

Three policies, by whose circumstances a step depends on (decision 6, policy.py):
  caller   what the calling framework's declaration names when the URL has no host: OpenFeign name= (a candidate
           service, no API chosen), the configuration key the address is read from (linked only when an API matches)
  target   how the target framework is reached: the port a URL without one means, the setting read when Compose
           declares no port (server.port), matching by the full request path (context-path)
  common   which services a host names and whether a call to its own service counts: "spring" (the caller's Compose
           networks, policy.COMMON_RULE) or "node" (every service name and Compose key); the default is "node", the
           rule of the deleted linking.py, replayed by ir/output.py for what the output kept of it
Several candidates link nothing. The API is chosen by the injected match policy (api_matching.match_target_api).
"""

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse, urljoin

from sade_code_worker.scan.api_matching import match_target_api

from . import IR_EMITTED, policy
from .facts import RESOLVED, UNRESOLVED, Call, Literal, Param
from .values import join_url, resolve


@dataclass
class Target:
    name: str
    hosts: set[str] = field(default_factory=set)
    ports: set[int] = field(default_factory=set)          # container ports Compose declares; empty: none declared
    framework: str | None = None                          # the key of the target policy
    compose: str | None = None                            # the Compose service key that runs it (the first)
    composes: set[str] = field(default_factory=set)       # every Compose service key that runs it (same build folder)
    built: set[str] = field(default_factory=set)          # a Spring module's build-folder keys: not for Spring callers
    config_ports: set[int] = field(default_factory=set)   # values of the target policy's port_key (server.port)
    module: str | None = None                             # the source folder (a Spring module)
    aliases: set[str] = field(default_factory=set)        # the service node's other names (spring.application.name):
                                                          # never linked by, only named in SERVICE_TARGET_UNVERIFIED

    def __post_init__(self):
        if self.compose:
            self.composes.add(self.compose)


@dataclass
class Link:
    call: Call
    url: str | None
    host: str | None
    port: int | None
    path: str | None                                      # the request path the call sends
    service: str | None = None
    target_api: dict | None = None
    state: str = RESOLVED
    reasons: list[str] = field(default_factory=list)
    ambiguous: bool = False
    basis: str | None = None                              # configured_address | service_name | api_match
    ambiguous_by: str | None = None                       # without an address: service_name | property_key
    candidates: list[str] = field(default_factory=list)   # the services a property key names (ambiguous_by)
    weak: bool = False                                    # reached only by the target's assumed default port
    unverified: bool = False                              # the host names a service the common rule does not reach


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
    # the new languages' relative URL joined to a client's base (the other scanners keep their reading)
    value = resolve(call.url, settings, url=True, relative=bool(call.base) and call.framework in IR_EMITTED)
    base = resolve(call.base, settings).text if call.base else None
    url = urljoin(base, value.text) if call.join == "rfc3986" and base and value.text is not None else \
        join_url(base, value.text)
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
    if url is None and not call.base and call.framework in IR_EMITTED:
        return _path_after_origin(call.url)
    relative = "".join(part.text for part in call.url if isinstance(part, Literal)) if all(
        isinstance(part, Literal) for part in call.url) else None
    if relative is not None and not re.match(r"^[a-z][a-z0-9+.-]*:", relative):
        return "/" + (relative.rstrip("/") + call.suffix).lstrip("/")
    return call.suffix if call.suffix.startswith("/") else None


def _path_after_origin(fragments) -> str | None:
    """The path of an absolute URL whose origin is not known (clients_db.md R-RQ-31, H-PY-63: [E(FOO_URL), L"/items"]
    sends /items): the path starts at the first "/" after the origin, which is a leading value or scheme://host (the
    host may be a value); a runtime value in the path is {name}, any other unknown piece leaves the path unknown."""
    text, values = "", []
    for fragment in fragments:
        if isinstance(fragment, Literal):
            if HOLE in fragment.text:
                return None
            text += fragment.text
        else:
            values.append(fragment)
            text += HOLE
    # a value right after a literal host ("http://svc{prefix}/items") may carry a path: not an origin
    origin = re.match(r"^(?:\x00|[a-z][a-z0-9+.-]*://(?:\x00|[^/?#\x00]*)(?::[0-9]*)?)", text)
    if origin is None or not text[origin.end():].startswith("/"):
        return None                                   # "{base}items", or no origin: not a path of its own
    later = iter(values[text[:origin.end()].count(HOLE):])
    path = ""
    for char in re.split(r"[?#]", text[origin.end():], maxsplit=1)[0]:
        if char != HOLE:
            path += char
            continue
        value = next(later)
        if not isinstance(value, Param):
            return None
        path += "{" + value.name + "}"
    return path


HOLE = "\x00"                                         # a value's place in _path_after_origin's text


def targets_from(ledger) -> list[Target]:
    found: dict[str, Target] = {}
    for item in ledger.configs:
        target = found.setdefault(item.service, Target(item.service, {item.service.lower()}))
        if item.key == "host" and item.value:
            target.hosts.add(str(item.value).lower())
            target.compose = target.compose or str(item.value)
            target.composes.add(str(item.value))
        elif item.key == "compose" and item.value:
            target.compose = str(item.value)
            target.composes.add(str(item.value))
        elif item.key == "port" and isinstance(item.value, int):
            target.ports.add(item.value)
        elif item.key == "language" and item.value:
            target.framework = target.framework or str(item.value)
        elif item.key == "module" and item.value:
            target.module = str(item.value)
    for target in found.values():                  # after "language": the target policy says which setting to read
        key = policy.TARGET_RULES.get(target.framework, policy.NO_TARGET_RULE).port_key
        target.config_ports = {item.value for item in ledger.configs
                               if key and item.service == target.name and item.key == key and isinstance(item.value, int)}
    return list(found.values())


def _named(host: str, caller: Target | None, targets: list[Target], common: str, compose,
           merged: bool = False) -> set[str]:
    """The common rule: the services a host names for this caller. merged: the scan merged languages, where main ran the
    old name rule after the analyzers on Spring calls too, so a Spring caller also reaches a Spring service by the
    Compose keys that build its folder (still only those its networks reach)."""
    if common == "spring":
        if compose is None or caller is None or not caller.composes:
            return set()
        keys = set().union(*(compose.host_candidates(key, host) for key in sorted(caller.composes)))
        spring = caller.framework == "spring" and not merged
        return {target.name for target in targets if (target.composes | (set() if spring else target.built)) & keys}
    return {target.name for target in targets if host.lower() in target.hosts}


def _unreached(host: str, caller: Target, targets: list[Target], compose) -> str | None:
    """Why a host that names a service of the scan links nothing under decision 1 (review of #134): a Compose service key
    or alias the caller's networks do not reach, or a service name (spring.application.name, a package name) that is no
    Compose host. The link stays an address; the reason names the services, as for a caller outside Compose."""
    keys = {key for key, service in compose.services.items()
            if key == host or any(host in aliases for aliases in service.aliases.values())}
    reached = set().union(*(compose.host_candidates(key, host) for key in sorted(caller.composes)))
    same = sorted(target.name for target in targets if (target.composes | target.built) & (keys - reached))
    if same:
        return f"the Compose service {host} is not on the caller's networks; services of that name: {', '.join(same)}"
    same = sorted(target.name for target in targets
                  if host.lower() in {target.name.lower()} | {alias.lower() for alias in target.aliases})
    if same:
        return (f"{host} is a service name, not a Compose service on the caller's networks; "
                f"services of that name: {', '.join(same)}")
    return None


def _port_ok(target: Target, scheme: str | None, port: int | None) -> bool:
    """The target rule: does the URL's port reach this service."""
    rule = policy.TARGET_RULES.get(target.framework, policy.NO_TARGET_RULE)
    if port is None and rule.default_port:
        port = 443 if scheme == "https" else 80
    declared = target.ports or (target.config_ports if rule.port_key else set())
    if not declared and rule.assumed_port:     # E-8 (다): no port evidence, any port is a candidate (link_calls: weak)
        return True
    if rule.ports_required:
        return port in declared
    return port is None or not declared or port in declared


def _property_key(call) -> str | None:
    """The property the analyzer reads the address from, as its linker does (_address_property_key); an OpenFeign url
    placeholder is not one: a declared URL that does not resolve links nothing (X2)."""
    return call.property_key


def _by_property(key: str, targets: list[Target]) -> list[Target]:
    """The caller rule's property-key reading: a word of the key that is a service's Compose key, name or folder."""
    words = {part.lower() for part in re.split(r"[._-]+", key) if part} - policy.GENERIC_KEY_PARTS
    found = []
    for target in targets:
        if not target.composes:
            continue
        names = {key.lower() for key in target.composes} | {target.name.lower(),
                                                             target.name.lower().removesuffix("-service")}
        if target.module:
            names.add(target.module.rstrip("/").rsplit("/", 1)[-1].lower())
        if words & names:
            found.append(target)
    return found


def _choose_api(match, method, path, apis: list[dict], target: Target, bare: bool = False):
    """The target rule's matching: by the full request path where the framework serves one (context-path). bare: a
    call without an address (caller rule) may send the service's own path, its configured base carrying the
    context-path: matched by that path when the full one matches nothing, as the Spring linker did."""
    rule = policy.TARGET_RULES.get(target.framework, policy.NO_TARGET_RULE)
    own = [api for api in apis if api["service"]["name"] == target.name]
    if not rule.full_path or not any(api.get("full_path") for api in own):
        found, reason = match(method, path, apis, target.name)
        return (found, reason) if found is not None or not path else _under_root_path(match, method, path, apis, own,
                                                                                      target, reason)
    listed = [{**api, "path": (api.get("full_path") or [None])[0] or api["path"], "service_path": api["path"]}
              for api in own]
    found, reason = match(method, path, listed, target.name, [api.get("request_conditions") or {} for api in listed])
    if found is None and bare:
        return match(method, path, own, target.name, [api.get("request_conditions") or {} for api in own])
    if found is None:
        return None, reason
    declared = next(api for api in listed if api["method"] == found["method"] and api["path"] == found["path"])
    return {"method": found["method"], "path": declared["service_path"]}, None


ROOT_PATH_UNCONFIRMED = "root_path "


def _under_root_path(match, method, path, apis, own, target, reason):
    """FastAPI root_path (runtime_checks.md): a request path carrying it reaches the API the app lists without it.
    FastAPI(root_path=) serves that path itself; `--root-path` of the server command only behind a proxy that strips
    the prefix, so a direct call by it is a candidate with the reason (link_calls marks it weak)."""
    roots = {(root["path"].rstrip("/"), root["source"]) for api in own for root in api.get("root_path") or []}
    for prefix, source in sorted(roots, key=lambda root: (-len(root[0]), root[1] != "code")):
        if path.startswith(prefix + "/"):
            found, _ = match(method, path[len(prefix):], apis, target.name)
            if found is not None:
                return found, None if source == "code" else (
                    f"{ROOT_PATH_UNCONFIRMED}{prefix} is set by the server command (--root-path): {target.name} serves "
                    f"{path[len(prefix):]} itself, and {path} only through a proxy that strips {prefix}, "
                    f"which no route of this scan confirms")
    return None, reason


def link_calls(calls, targets: list[Target], apis: list[dict], settings_of, match=match_target_api, *,
               common: str = "node", compose=None, merged: bool = False) -> list[Link]:
    by_name = {target.name: target for target in targets}
    links = []
    for call in calls:
        url, value = call_url(call, settings_of(call.service))
        scheme, host, port, _ = endpoint(url)
        path = request_path(call, url)
        link = Link(call, url, host, port, path, state=value.state, reasons=list(value.reasons))
        links.append(link)
        if host is None:
            link.state = UNRESOLVED
            _caller_rule(link, call, targets, apis, match, by_name.get(call.service))
            continue
        caller = by_name.get(call.service)
        named = _named(host, caller, targets, common, compose, merged)
        candidates = {name for name in named if _port_ok(by_name[name], scheme, port)}
        if common == "spring" and (compose is None or caller is None or not caller.composes):
            # decision 6, case 5: without the caller's deployment no name resolves; say which services carry it
            same = sorted(target.name for target in targets if host.lower() in target.hosts)
            link.reasons.append("the caller has no deployment information (not in Compose)"
                                + (f"; services of that name: {', '.join(same)}" if same else ""))
        elif common == "spring" and not named:
            reason = _unreached(host, caller, targets, compose)
            if reason:
                link.reasons.append(reason)
                link.unverified = True
        if common == "node" and call.service in candidates and len(candidates) > 1:
            candidates.discard(call.service)
        if len(candidates) != 1:
            link.ambiguous = len(candidates) > 1
            link.candidates = sorted(candidates) if link.ambiguous else []
            continue
        target = by_name[next(iter(candidates))]
        link.service, link.basis = target.name, "configured_address"
        rule = policy.TARGET_RULES.get(target.framework, policy.NO_TARGET_RULE)
        if rule.assumed_port and not (target.ports or target.config_ports):
            link.weak = True
            link.reasons.append(f"no port of {target.name} is declared (Compose ports or the server command); "
                                f"the server default {rule.assumed_port} is no evidence")
        link.target_api, reason = _choose_api(match, call.method, path if value.text is not None else None, apis,
                                              target)
        if reason:
            link.reasons.append(reason)
            link.weak = link.weak or bool(link.target_api) and reason.startswith(ROOT_PATH_UNCONFIRMED)
    return links


def _caller_rule(link: Link, call, targets: list[Target], apis: list[dict], match, caller: Target | None = None) -> None:
    rule = policy.CALLER_RULES.get(call.framework, policy.NO_CALLER_RULE)
    hint = call.service_hint
    if rule.service_name and hint and "${" not in hint:
        named = [target for target in targets if target.name == hint]
        if len(named) == 1:
            link.service, link.basis = hint, "service_name"
        link.ambiguous = len(named) > 1
        if link.ambiguous:
            link.ambiguous_by = "service_name"
        if named:
            return
    # the old Spring linker read the property key only for a caller Compose runs (_compose_for_module): a module
    # that two Compose services build, or none, has no deployment to say which services it reaches
    key = _property_key(call) if rule.property_key and caller is not None and caller.compose else None
    if key is None:
        return
    found = _by_property(key, targets)
    if len(found) > 1:
        link.ambiguous, link.ambiguous_by, link.candidates = True, "property_key", [target.name for target in found]
        return
    if found:
        target_api, reason = _choose_api(match, call.method, link.path, apis, found[0], bare=True)
        if target_api is not None:
            link.service, link.target_api, link.basis = found[0].name, target_api, "api_match"
