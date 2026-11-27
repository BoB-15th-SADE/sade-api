"""External exposure per API (mapping_rules.md chapter 11)."""

import ipaddress
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from .model import Json, MappingInputs
from .names import ServiceNames
from .paths import GatewayRoute

DEFAULT_INTERNAL = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10")
EXPOSURE_FROM_ORDER = ("log_ip", "log_service", "code_route", "settings_gateway", "spec_servers", "spec_x_internal")
EXPOSED = {"public", "partner"}

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _networks(cidrs: Iterable[str]) -> list[Network]:
    found = []
    for cidr in cidrs:
        try:
            found.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue
    return found


def _ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _in(ip, networks: list[Network]) -> bool:
    return any(ip.version == n.version and ip in n for n in networks)


class ExposureJudge:
    def __init__(
        self,
        inputs: MappingInputs,
        names: ServiceNames,
        routes: list[GatewayRoute],
        gateways: set[str],
        open_ended_routes: bool,
        settings_routes: list[GatewayRoute],
    ):
        settings = inputs.settings
        self.names = names
        self.routes = routes
        self.settings_routes = settings_routes
        self.gateways = gateways
        self.open_ended_routes = open_ended_routes
        self.internal = _networks(settings.get("internal_networks") or DEFAULT_INTERNAL)
        self.partner = _networks(p.get("cidr") for p in settings.get("partner_ips") or [] if p.get("cidr"))
        self.client_ips: dict[str, set[str]] = {}
        clients = (inputs.log_flow or {}).get("sade.clients") or []
        for client in clients:
            self.client_ips.setdefault(names.group(client["to"]), set()).update(client.get("ips") or [])
        self.has_clients = bool(clients)

    # ---- observed: exposure ------------------------------------------------------------------

    def classify(self, ips: Iterable[str]) -> str:
        parsed = [ip for ip in (_ip(value) for value in ips) if ip is not None]
        if not parsed:
            return "unknown"
        partner = False
        for ip in parsed:
            if _in(ip, self.partner):
                partner = True
            elif not _in(ip, self.internal):
                return "public"
        return "partner" if partner else "internal"

    def _service_ips(self, group: str, method: str, path_key: str) -> set[str]:
        """Fallback while per-API IPs are missing: IPs of Clients calls to this service, plus IPs of
        Clients calls to a gateway whose route reaches this API."""
        ips = set(self.client_ips.get(group, ()))
        for route in self.routes:
            if route.target == group and route.gateway in self.client_ips and route.reaches(method, path_key) is True:
                ips |= self.client_ips[route.gateway]
        return ips

    # ---- configured: reachable ---------------------------------------------------------------

    def _code_reachable(self, group: str, method: str, path_key: str) -> tuple[bool | None, bool]:
        """(code basis, uncertain). uncertain = a route with an unknown target or an unreadable
        condition might reach this API, so no other basis may say it is unreachable."""
        if not self.gateways or group in self.gateways:
            return None, False  # no material (no gateway, or the gateway's own API)
        results = [route.reaches(method, path_key) for route in self.routes if route.target == group]
        if any(r is True for r in results):
            return True, False
        if self.open_ended_routes or any(r is None for r in results):
            return None, True
        return False, False

    def _settings_reachable(self, group: str, method: str, path_key: str) -> bool | None:
        """Settings `gateway_rules` mean the same as code routes, written by people. Only the services
        a rule names are judged; other services get no settings basis."""
        named = {route.target for route in self.settings_routes}
        if group not in named or group in self.gateways:
            return None
        return any(route.reaches(method, path_key) is True for route in self.settings_routes if route.target == group)

    def _public_host(self, host: str | None) -> bool | None:
        if not host:
            return None
        ip = _ip(host)
        if ip is not None:
            return not _in(ip, self.internal)
        return "." in host and host.lower() != "localhost"

    def _spec_reachable(self, document: Mapping[str, Any] | None, operation: Mapping[str, Any] | None) -> tuple[bool | None, str | None]:
        if document is None:
            return None, None
        if (operation or {}).get("x-internal") is True:
            return False, "spec_x_internal"
        hosts = [self._public_host(urlsplit(s.get("url") or "").hostname) for s in document.get("servers") or []]
        hosts = [h for h in hosts if h is not None]
        if not hosts:
            return None, None
        return any(hosts), "spec_servers"

    # ---- result ------------------------------------------------------------------------------

    def judge(
        self,
        group: str,
        method: str,
        path_key: str,
        *,
        calls: int,
        client_ips: set[str] | None,
        spec_document: Mapping[str, Any] | None,
        spec_operation: Mapping[str, Any] | None,
    ) -> Json:
        used = set()
        if client_ips is not None:
            exposure = self.classify(client_ips)
            used.add("log_ip")
        elif calls > 0:
            # observed basis only for APIs that were called; reachable covers the rest
            exposure = self.classify(self._service_ips(group, method, path_key))
            if exposure != "unknown":
                used.add("log_service")
        else:
            exposure = "unknown"

        code, uncertain = self._code_reachable(group, method, path_key)
        if code is not None or uncertain:  # considered, whatever the answer
            used.add("code_route")
        settings = self._settings_reachable(group, method, path_key)
        if settings is not None:
            used.add("settings_gateway")
        spec, spec_from = self._spec_reachable(spec_document, spec_operation)
        if spec_from:
            used.add(spec_from)
        values = [v for v in (code, settings, spec) if v is not None]
        if True in values:
            reachable = True
        elif uncertain or not values:
            reachable = None  # "not reachable" needs every way in ruled out
        else:
            reachable = False

        if not self.gateways or not self.has_clients:
            bypass = None
        else:
            bypass = group not in self.gateways and group in self.client_ips

        return {
            "sade.exposure": exposure,
            "sade.reachable": reachable,
            "sade.gateway_bypass": bypass,
            "sade.external": external(exposure, reachable),
            "sade.exposure_from": [name for name in EXPOSURE_FROM_ORDER if name in used],
        }


def external(exposure: str, reachable: bool | None) -> str:
    """The one exposure answer for screens and filters (v1.4): none only when both bases say so."""
    if exposure in EXPOSED or reachable is True:
        return "public"
    if exposure == "internal" and reachable is False:
        return "none"
    return "unknown"


def is_exposed(api: Mapping[str, Any]) -> bool:
    return api["sade.external"] == "public"
