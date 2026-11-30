"""Base URLs and outside paths per API (mapping_rules.md chapter 12, v1.6)."""

import ipaddress
from typing import Any, Mapping
from urllib.parse import urlsplit

from sade_common.paths import make_path_key

from .model import Json, MappingInputs
from .names import ServiceNames
from .paths import GatewayRoute


def domain(host: Any) -> str | None:
    """Lower-case host without port, or None for an IP, `localhost`, a name without a dot or a
    wildcard pattern (`*.shop.com` is a condition, not an address). Host values can be anything a
    client sent, so only names that look like domains are kept."""
    if not isinstance(host, str):
        return None
    host = host.strip().lower()
    if host.startswith("["):  # [v6]:port
        return None
    host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    if not host or host == "localhost" or "." not in host or "*" in host:
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        return host


def _url(scheme: Any, host: str) -> str:
    return f"{scheme.lower()}://{host}" if isinstance(scheme, str) and scheme else host


def _named(path: str) -> int:
    """How many path parameters carry a name (`{userId}` counts, `{}` does not)."""
    return sum(1 for segment in path.split("/") if segment.startswith("{") and segment != "{}")


class AddressBuilder:
    def __init__(self, inputs: MappingInputs, names: ServiceNames, routes: list[GatewayRoute], settings_routes: list[GatewayRoute]):
        self.names = names
        self.routes = routes
        self.settings_routes = settings_routes
        self.settings_hosts: dict[str, list[str]] = {}
        for item in inputs.settings.get("address_services") or []:
            host = domain(item.get("address"))
            if host and item.get("service"):
                hosts = self.settings_hosts.setdefault(names.group(item["service"]), [])
                if host not in hosts:
                    hosts.append(host)

    # ---- base URLs ---------------------------------------------------------------------------

    def _base_urls(self, entry: Any) -> list[Json]:
        """Sources in order settings, log, code_route, spec. One row per domain and scheme: http and
        https both stay (outside http use is itself a finding), a row without a scheme joins the
        scheme row with the most calls. A merged row keeps the first source's `from`."""
        found: list[tuple[str, str | None, str, int | None]] = []  # (domain, scheme, from, calls)
        for host in self.settings_hosts.get(entry.group, []):
            found.append((host, None, "settings", None))

        log_calls: dict[tuple[str, str | None], int] = {}
        for item in entry.log_base_urls:
            host = domain(item.get("domain"))
            if host:
                scheme = item.get("scheme").lower() if isinstance(item.get("scheme"), str) and item.get("scheme") else None
                log_calls[(host, scheme)] = log_calls.get((host, scheme), 0) + int(item.get("calls") or 0)
        for (host, scheme), calls in sorted(log_calls.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1] or "")):
            found.append((host, scheme, "log", calls))

        for route in self.routes:
            host = domain(route.host)
            if host and route.target == entry.group and route.reaches(entry.method, entry.path_key) is True:
                found.append((host, None, "code_route", None))

        if entry.spec is not None:
            for server in entry.spec.upload.document.get("servers") or []:
                parts = urlsplit(server.get("url") or "")
                host = domain(parts.hostname)
                if host:  # Retain the declared address; it does not prove external access.
                    found.append((host, parts.scheme or None, "spec", None))

        rows: list[tuple[int, str, str | None, str, int | None]] = []  # (first index, domain, scheme, from, calls)
        by_domain: dict[str, list[tuple[int, str | None, str, int | None]]] = {}
        for index, (host, scheme, source, calls) in enumerate(found):
            by_domain.setdefault(host, []).append((index, scheme, source, calls))
        for host, items in by_domain.items():
            schemed: dict[str, list] = {}
            for index, scheme, source, calls in items:
                if scheme:
                    row = schemed.setdefault(scheme, [index, source, None])
                    if row[2] is None and calls is not None:
                        row[2] = calls
            bare = [(index, source, calls) for index, scheme, source, calls in items if not scheme]
            if not schemed:
                index, source, _ = bare[0]
                calls = next((c for _, _, c in bare if c is not None), None)
                rows.append((index, host, None, source, calls))
                continue
            if bare:
                # most calls wins, then the first seen
                target = max(schemed, key=lambda s: (schemed[s][2] or 0, -schemed[s][0]))
                first_bare = bare[0]
                if first_bare[0] < schemed[target][0]:
                    schemed[target][0], schemed[target][1] = first_bare[0], first_bare[1]
                if schemed[target][2] is None:
                    schemed[target][2] = next((c for _, _, c in bare if c is not None), None)
            for scheme, (index, source, calls) in schemed.items():
                rows.append((index, host, scheme, source, calls))
        return [{"url": _url(scheme, host), "from": source, "calls": calls} for _, host, scheme, source, calls in sorted(rows, key=lambda r: r[0])]

    # ---- outside paths -----------------------------------------------------------------------

    def _external_paths(self, entry: Any, path_template: str | None) -> list[Json]:
        found = [(path, "log") for path in entry.log_external_paths]
        if path_template:
            # the code scan followed the gateway rules back through every hop (exposure.urls): its outside paths, as
            # they are. Only an API it has none for (the gateway is in another scan) is read from the route one hop back
            urls = ((entry.code.api.get("exposure") or {}).get("urls") or []) if entry.code else []
            scanned = [url["path"] for url in urls if isinstance(url, dict) and isinstance(url.get("path"), str)]
            found.extend((path, "code_route") for path in scanned)
            for source, routes in (("code_route", [] if scanned else self.routes), ("settings_gateway", self.settings_routes)):
                for route in routes:
                    if route.target == entry.group:
                        found.extend((path, source) for path in route.outside_paths(entry.method, entry.path_key, path_template))
        # the same path means the same path key; the spelling with parameter names is kept
        own = make_path_key(path_template, "declared") if path_template else None
        statuses = self._route_statuses(entry)
        rows: dict[str, dict] = {}
        for path, source in found:
            key = make_path_key(path, "declared")
            if key == own:
                continue
            row = rows.get(key)
            if row is None:
                row = rows[key] = {"path": path, "from": source}
                if key in statuses:
                    row.update(statuses[key])
            elif _named(path) > _named(row["path"]):
                row["path"] = path
            if row["from"] == "log" and source != "log":
                row.setdefault("configured_by", source)   # logged (from: log) and also configured: shown apart
        return list(rows.values())

    @staticmethod
    def _route_statuses(entry: Any) -> dict[str, Json]:
        """Per outside path: whether the deployment its gateway rule forwards to registers the API (code scan)."""
        rank = {"deployed": 0, "not_deployed": 1, "configuration": 2}
        best: dict[str, Json] = {}
        urls = ((entry.code.api.get("exposure") or {}).get("urls") or []) if entry.code else []
        for url in urls:
            if not isinstance(url, dict) or url.get("route_status") not in rank or not isinstance(url.get("path"), str):
                continue
            key = make_path_key(url["path"], "declared")
            status = {"route_status": url["route_status"],
                      **({"environment": url["deployment"]["environment"]} if url.get("deployment") else {})}
            if key not in best or rank[status["route_status"]] < rank[best[key]["route_status"]]:
                best[key] = status
        return best

    def build(self, entry: Any, path_template: str | None) -> Json:
        return {"sade.base_urls": self._base_urls(entry), "sade.external_paths": self._external_paths(entry, path_template)}
