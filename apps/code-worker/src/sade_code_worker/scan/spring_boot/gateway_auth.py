"""Login checks a gateway makes for the services behind it.

A Spring Cloud Gateway (or Zuul) application can check logins for every route it forwards: Spring Security rules or a
Sa-Token filter, written against the paths the gateway receives (/mall-admin/**). Each API's exposure lists the ways
in through a gateway with the path the gateway sees; the gateway's URL rules are run on that path.

  every way in through a gateway that requires a login, no published port that skips them  -> required
  the same, but a port of the service is published (it can be called without the gateway)  -> unknown, with the reason
    and whether the service checks logins itself (no check read: the published port is a way in with no login)
  every gateway lets it through, and the service has no login check of its own              -> anonymous
  any way in undecided, or the gateways disagree                                            -> unknown, with the reason

The API's own required verdict is kept; it holds whichever way the request comes in.
"""

import re

from sade_code_worker.scan.spring_boot.java_mapping import JavaClass

AUTH_HOOKS = {"Filter", "OncePerRequestFilter", "GenericFilterBean", "HandlerInterceptor", "AsyncHandlerInterceptor",
              "HandlerInterceptorAdapter", "WebFilter", "GlobalFilter", "GatewayFilter", "AbstractGatewayFilterFactory",
              "ZuulFilter"}
SECURITY_DEPENDENCY = re.compile(r"spring-boot-starter-security|spring-security-(?:config|web)|spring-cloud-starter-security")
DEV = {"dev", "develop", "development", "local"}


class UnreadAuth:
    """True for a module that may check logins in a way not read: a Spring Security dependency in its build (or a
    parent build), or a class of its own that is a servlet / WebFlux / gateway filter or a handler interceptor."""

    def __init__(self, files: dict[str, str], classes: dict[tuple[str, str], JavaClass]):
        self.files = files
        # The filter and interceptor classes themselves, so a check can follow the classes an application reads
        # (a JWT filter in a shared module), not only the module that declares the API.
        self.hooked_classes = [clazz for clazz in classes.values() if clazz.dependency is None and {
            name.split("<", 1)[0].rsplit(".", 1)[-1] for name in [clazz.extends or "", clazz.superclass or "",
                                                                    *clazz.interfaces]} & AUTH_HOOKS]
        self.hooked = {clazz.module for clazz in self.hooked_classes}

    def __call__(self, module: str) -> bool:
        if module in self.hooked:
            return True
        parts = [] if module == "." else module.split("/")
        for depth in range(len(parts) + 1):
            folder = "/".join(parts[:depth])
            for name in ("pom.xml", "build.gradle", "build.gradle.kts"):
                text = self.files.get(f"{folder}/{name}" if folder else name)
                if text and SECURITY_DEPENDENCY.search(text):
                    return True
        return False


def apply_gateway_auth(apis: list[dict], service_modules: dict[str, str], rules, unread_auth) -> None:
    """Add what the gateways decide to each API's auth_evidence. `service_modules` maps a lower-case service name to
    the one module that runs it (gateways in the exposure are named by service); `rules` is SecurityRules."""
    for api in apis:
        exposure = api.get("exposure") or {}
        ways = [url for url in exposure.get("urls") or [] if url.get("gateways")]
        module = service_modules.get(api["service"]["name"].lower())
        if not ways or not api.get("method") or module is None:
            continue
        own = api["code"].get("auth_evidence")
        if own and own.get("mode") == "required":
            continue
        verdicts = [_way(url, api["method"], service_modules, rules) for url in ways]
        if all(verdict is None for verdict in verdicts):
            continue
        declarations = [item for verdict in verdicts if verdict for item in verdict[1]]
        modes = {verdict[0] if verdict else "unknown" for verdict in verdicts}
        # the service itself lets the request in: its own rules say so, or it has no login check that could be read
        backend_open = bool(own and own.get("mode") == "anonymous") or (
            not own and rules.decide_url(lambda clazz: clazz.module == module, module, api["path"],
                                         api["method"])[0] is None and not unread_auth(module))
        if modes == {"required"}:
            if bypass := [entry for entry in exposure.get("direct") or []
                          if entry.get("exposure") == "public" and entry.get("env") not in DEV]:
                own_check = "service_has_no_login_check" if backend_open else "service_login_check_not_read"
                api["code"]["auth_evidence"] = _evidence(
                    "unknown", own, ["published_port_skips_gateway", own_check],
                    declarations + [_published(entry) for entry in bypass])
            else:
                api["code"]["auth_evidence"] = _evidence("required", own, ["through_gateway"], declarations)
        elif modes == {"anonymous"}:
            if backend_open:
                api["code"]["auth_evidence"] = _evidence("anonymous", own, ["through_gateway"], declarations)
        elif not own:
            api["code"]["auth_evidence"] = _evidence("unknown", None, ["gateway_undecided"], declarations)


def _way(url: dict, method: str, service_modules: dict[str, str], rules) -> tuple[str, list[dict]] | None:
    """(mode, declarations) the entry gateway decides for this way in, or None when it is not a scanned Spring
    application or has no URL rules (an nginx proxy: what it checks is not read here)."""
    module = service_modules.get(str(url["gateways"][0]).lower())
    if module is None:
        return None
    mode, declarations = rules.decide_url(lambda clazz: clazz.module == module, module, url["path"], method)
    if mode is None:
        return None
    if mode == "anonymous" and len(url["gateways"]) > 1:
        return "unknown", declarations          # a gateway further along may still check the login
    return mode, declarations


def _evidence(mode: str, own: dict | None, conditions: list[str], declarations: list[dict]) -> dict:
    merged = list((own or {}).get("declarations") or [])
    for item in declarations:
        if item not in merged:
            merged.append(item)
    return {"mode": mode, "conditions": sorted({*((own or {}).get("conditions") or []), *conditions}),
            "declarations": merged, "checks": list((own or {}).get("checks") or [])}


def _published(entry: dict) -> dict:
    # compose ports are often written for running it locally: the deployment may not publish them
    name = ("published port in a compose file (same in production not confirmed)" if entry.get("kind") == "compose"
            else "published port")
    return {"name": name, "values": [str(port) for port in entry.get("ports") or []],
            "source": {"file": entry["evidence"]["file"], "line": entry["evidence"].get("line") or 1}}
