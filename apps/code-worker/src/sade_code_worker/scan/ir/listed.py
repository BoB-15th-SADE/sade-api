"""Adapters that transcribe (stage 6, shadow): a framework analyzer that already computed each route's final path
(Fastify, Next.js, Laravel, Symfony, Slim, and the APIs a library registers) hands its listed rows over as Route facts
as they are. Nothing is computed again: one root router per service, the row's path a single Literal (Unknown when the
analyzer lists the row without a path), its auth judgement unchanged."""

from sade_code_worker.scan.ir import enabled
from sade_code_worker.scan.ir.facts import Literal, Location, Mount, Route, Unknown
from sade_code_worker.scan.ir.paths import chain_key

# the analyzer's own final path: listed as written, a null path included (policy.LISTS_UNRESOLVED_PATHS)
LISTED = "listed"


def record_listed_route(ledger, api, kind: str, syntax: str = LISTED) -> None:
    framework, code = api["code"]["framework"], api["code"]
    if not enabled(framework):
        return
    service, path = api["service"]["name"], api["path"]
    router = f"{kind}:{service}:{framework}"
    ledger.frameworks.add(framework)
    ledger.mount(Mount("root:" + router, service, None, router, [], None, kind="root"))
    route = ledger.route(Route(f"{code['file']}:{code['line']}:{api['method']}:{path}@{router}", framework, router,
                               api["method"], [Literal(path) if path is not None else Unknown("the analyzer lists no path")],
                               Location(code["file"], code["line"]), syntax=syntax))
    route.auth.setdefault(chain_key((router,), ""), {})[path] = {"access": code.get("access"),
                                                                "auth_evidence": code.get("auth_evidence")}


def record_services(ledger, services, language: str = "node") -> None:
    """Config facts of the Node.js (or PHP) services: name, Compose host and ports, deployment environment."""
    for directory, settings in services.items():
        ledger.config(settings.name, "name", settings.name)
        ledger.config(settings.name, "language", language)
        ledger.config(settings.name, "directory", directory)       # the analyzer's node ids carry it (ir/output.py)
        if settings.compose is not None:
            ledger.config(settings.name, "host", settings.compose.key)
        for port in settings.ports or []:
            ledger.config(settings.name, "port", port)
        for key, (value, _) in settings.env.items():
            ledger.config(settings.name, "env:" + key, value)
