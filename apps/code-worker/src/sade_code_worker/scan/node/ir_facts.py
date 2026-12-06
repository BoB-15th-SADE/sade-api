"""The Node.js adapter's side of the shared IR (shadow mode): turn what the engine already read into ledger facts.

Nothing here changes what the engine lists. The hooks run only when the adapter has a ledger (scan/ir enabled()).
Values are taken from the engine's evaluator: a deployment environment value stays an EnvRef, the source default of
`process.env.X || 'd'` an EnvRef with that default, a known string a Literal; a value only known at request time is a
Param inside a template string (as the engine writes `{id}`) and Unknown anywhere else.
"""

import re

from sade_code_worker.scan.ir.facts import Call, EnvRef, Literal, Location, Mount, Param, Route, Status, Unknown, \
    PARTIAL, UNRESOLVED
from sade_code_worker.scan.ir import enabled
from sade_code_worker.scan.ir.paths import chain_key
from sade_code_worker.scan.node.engine.node_eval import Const, EnvDefault, EnvValue, Unknown as EngineUnknown
from sade_code_worker.scan.node.engine.node_index import line_of, string_value, text

_ENV_NAME = re.compile(r"process\.env\s*(?:\.\s*([A-Za-z_$][\w$]*)|\[\s*['\"`]([^'\"`]+)['\"`]\s*\])")


def auth(access, evidence=None) -> dict:
    """The judgement as the inventory carries it (code.access, code.auth_evidence), unchanged."""
    return {"access": access, "auth_evidence": evidence}


def _value_fragment(value, node, src, template: bool):
    if isinstance(value, EnvValue) and isinstance(value.value, str):
        return EnvRef(value.env_name)
    if isinstance(value, EnvDefault) and isinstance(value.value, str):
        found = _ENV_NAME.search(value.env or "")
        return EnvRef(next(group for group in found.groups() if group) if found else value.env, default=value.value)
    if isinstance(value, Const) and isinstance(value.value, (str, int)) and not isinstance(value.value, bool):
        return Literal(str(value.value))
    if template:
        return Param(re.sub(r"[^A-Za-z0-9_]", "", text(node, src).rsplit(".", 1)[-1]) or "param")
    return Unknown(f"{text(node, src)[:80]} is not statically known")


def fragments(evaluate, deref, node, src) -> list:
    """Fragments of a path or URL expression; `evaluate(node)` is the engine's evaluation in the right context."""
    if node is None:
        return [Unknown("no expression")]
    literal = string_value(node, src)
    if literal is not None:
        return [Literal(literal)]
    if node.type == "parenthesized_expression" and node.named_children:
        return fragments(evaluate, deref, node.named_children[0], src)
    if node.type == "template_string":
        out = []
        for child in node.named_children:
            if child.type in ("string_fragment", "escape_sequence"):
                out.append(Literal(text(child, src)))
            elif child.type == "template_substitution":
                expr = child.named_children[0] if child.named_children else None
                if expr is None:
                    out.append(Unknown("empty substitution"))
                    continue
                out.append(_value_fragment(deref(evaluate(expr)), expr, src, True))
        return out
    operator = node.child_by_field_name("operator")
    if node.type == "binary_expression" and operator is not None and text(operator, src) == "+":
        return fragments(evaluate, deref, node.child_by_field_name("left"), src) + \
            fragments(evaluate, deref, node.child_by_field_name("right"), src)
    return [_value_fragment(deref(evaluate(node)), node, src, False)]


def evaluator(ev, ctx):
    """The engine's evaluation for shadow reads: it neither uses the analysis step budget nor counts a budget hit
    (the Fastify reader turns those counts into issues), and a failure is an unknown value, never a failed scan."""
    def evaluate(node):
        steps, exceeded = ev.steps, dict(ev.exceeded)
        try:
            return ev.ev(node, ctx)
        except Exception as exc:                 # noqa: BLE001
            return EngineUnknown(type(exc).__name__)
        finally:
            ev.steps, ev.exceeded = steps, exceeded
    return evaluate


def url_fragments(ev, node, ctx) -> list:
    return fragments(evaluator(ev, ctx), ev.deref, node, ctx.file.src)


class ExpressRecorder:
    """Mount and Route facts from the Express walker (node_express.ExpressBuilder)."""

    def __init__(self, builder, ledger):
        self.b, self.ledger = builder, ledger
        ledger.frameworks.add("express")

    def _evaluate(self, ctx):
        return evaluator(self.b.ev, ctx)

    def root(self, router, service, kind):
        where = Location(router.file.rel, line_of(router.node))
        self.ledger.mount(Mount("root:" + router.key, service, None, router.key, [], where,
                                kind="orphan" if kind not in ("app", "assumed-app") else "root"))

    def mount(self, router, child, e, p, service):
        f = e["file"]
        where = Location(f.rel, line_of(e["node"]), e["node"].start_byte)
        if isinstance(p, str):
            args = e["args"]
            first = args[0] if args else None
            value = self.b.ev.deref(first[1]) if first is not None else None
            if first is not None and isinstance(value, Const) and isinstance(value.value, str) and value.value == p:
                path = fragments(self._evaluate(e["ctx"]), self.b.ev.deref, first[0], f.src)
            else:
                path = [Literal(p)]
            status = Status()
        else:
            path, status = [Unknown(p.reason)], Status(UNRESOLVED, p.reason)
        conditions = list(e["conditions"])
        self.ledger.mount(Mount(f"{f.rel}:{e['node'].start_byte}:{router.key}->{child.key}:{p if isinstance(p, str) else '?'}",
                                service, router.key, child.key, path, where, conditions=conditions, status=status))

    def route_handler(self, parent, child, e, raw_pattern, service):
        f = e["file"]
        self.ledger.mount(Mount(f"{f.rel}:{e['node'].start_byte}:{parent}=>{child.key}:{raw_pattern}", service,
                                parent, child.key, [], Location(f.rel, line_of(e["node"]), e["node"].start_byte),
                                kind="route-handler", conditions=list(e["conditions"]),
                                pattern={"path": raw_pattern, "method": e["method"]}))

    def route(self, router, e, raw_rel, method, prefix, stack, ops, major):
        f = e["file"]
        verb = "*" if method == "all" else method.upper()
        route = self.ledger.route(Route(f"{f.rel}:{e['node'].start_byte}:{verb}:{raw_rel}", "express", router.key, verb,
                                        [Literal(raw_rel)], Location(f.rel, line_of(e["node"]), e["node"].start_byte),
                                        conditions=list(e["conditions"]),
                                        syntax="express" + (str(major) if major else "")))
        # code.access of each listed path of this chain, exactly as the Express analysis writes it into the inventory
        from sade_code_worker.scan.node.convert import access
        route.auth.setdefault(chain_key(stack, prefix), {op["path"]: auth(access(op)[0]) for op in ops})


def express_recorder(builder, ledger):
    return ExpressRecorder(builder, ledger) if enabled("express") else None


def sink_parts(ev, url_node, ctx, sink, base) -> dict:
    """The URL of an HTTP sink as fragments; the request-config and forwarded-arguments forms keep the engine's value."""
    if url_node is not None and url_node.type != "spread_element":
        url = url_fragments(ev, url_node, ctx)
    else:
        url = [Literal(sink.url)] if sink.url is not None else [Unknown(sink.unresolved or "URL is not statically known")]
    return {"url": url, "base": [Literal(base)] if base else None}


def record_call(ledger, sink, site, service) -> None:
    """A Call fact for one HTTP sink, kept when the URL is not known (partial / unresolved + reason)."""
    parts = sink.ir or {}
    file, line, start = parts.get("where") or (site["file"], site["line"], None)
    url = parts.get("url") or ([Literal(sink.url)] if sink.url is not None else
                               [Unknown(sink.unresolved or "URL is not statically known")])
    base = parts.get("base")
    if sink.url is None:
        status = Status(UNRESOLVED, sink.unresolved or "URL is not statically known")
    elif any(isinstance(part, EnvRef) and part.default is not None for part in url + (base or [])):
        status = Status(PARTIAL, "the URL uses the source default of an environment value")
    else:
        status = Status()
    # one call site can send several requests (a shared forwarder called with different arguments): one fact each
    site = f"{file}:{start if start is not None else line}"
    ledger.call(Call(f"{service}:{site}:{sink.method}:{url!r}:{base!r}", service, "node", Location(file, line, start),
                     sink.method, url, sink.library, base, status, path_known=sink.path_known))


def record_services(ledger, services) -> None:
    """Config facts of the Node.js services: name, Compose host and ports, deployment environment."""
    for directory, settings in services.items():
        ledger.config(settings.name, "name", settings.name)
        ledger.config(settings.name, "language", "node")
        if settings.compose is not None:
            ledger.config(settings.name, "host", settings.compose.key)
        for port in settings.ports or []:
            ledger.config(settings.name, "port", port)
        for key, (value, _) in settings.env.items():
            ledger.config(settings.name, "env:" + key, value)


class NestRecorder:
    """NestJS routes as Mount chains: application -> global prefix (unless excluded) -> URI version -> RouterModule
    prefix -> controller path; the method path is the Route. One router per chain, so a route the global prefix
    excludes sits under its own controller router."""

    def __init__(self, builder, ledger):
        self.b, self.ledger = builder, ledger
        self.pieces: dict[int, tuple] = {}
        ledger.frameworks.add("nestjs")

    def keep(self, op, f, cls, cfg, version, mprefix, cp, p, verb, vdec):
        if op is not None:
            self.pieces[id(op)] = (f, cls, cfg, version, mprefix, cp, p, verb, vdec)

    def record(self, op, app) -> None:
        from sade_code_worker.scan.ir.paths import join
        from sade_code_worker.scan.node.convert import access
        from sade_code_worker.scan.node.engine.node_nest import UNKNOWN_VERSION
        found = self.pieces.get(id(op))
        if found is None:
            return
        f, cls, cfg, version, mprefix, cp, p, verb, vdec = found
        service = op["service"]
        app_key = f"{app.root_file}:{app.root_line}" if app is not None else "-"
        router = f"nest:{service}:{app_key}"
        self.ledger.mount(Mount("root:" + router, service, None, router, [],
                                Location(app.root_file, app.root_line) if app is not None else None, kind="root"))
        routers, prefix = [router], ""
        _, excluded = self.b.full_path(cfg, version, mprefix, cp, p, verb)
        steps = []
        if self.b.a.applications is not None and cfg.get("prefix_unknown"):
            steps.append(("prefix", Unknown("global prefix is not static"), cfg["prefix_unknown"]))
        elif cfg["prefix"] and not excluded:
            steps.append(("prefix", Literal("/" + cfg["prefix"].strip("/")), cfg["evidence"].get("prefix")))
        if cfg["versioning"] == "URI" and version is UNKNOWN_VERSION:
            steps.append(("version", Unknown("URI version is not static"), None))
        elif cfg["versioning"] == "URI" and isinstance(version, str) and version:
            steps.append(("version:" + version, Literal((cfg["version_prefix"] or "") + version), None))
        if mprefix:
            steps.append(("module:" + mprefix, Literal(mprefix), None))
        name = text(cls.child_by_field_name("name"), f.src)
        steps.append((f"controller:{f.rel}:{name}:{cp}", Literal(cp), {"file": f.rel, "line": line_of(cls)}))
        for label, part, where in steps:
            child = routers[-1] + "|" + label
            status = Status(UNRESOLVED, part.reason) if isinstance(part, Unknown) else Status()
            self.ledger.mount(Mount(routers[-1] + "->" + child, service, routers[-1], child, [part],
                                    Location(where["file"], where["line"]) if where else None, status=status))
            routers.append(child)
            if isinstance(part, Literal):
                prefix = join(prefix, part.text)
        source = op["source"]
        route = self.ledger.route(Route(f"{source['file']}:{vdec.start_byte}:{verb}:{p}@{routers[-1]}", "nestjs",
                                        routers[-1], verb, [Literal(p)],
                                        Location(source["file"], source["line"], vdec.start_byte),
                                        conditions=list(op.get("application_conditions") or []), syntax="nestjs"))
        route.auth.setdefault(chain_key(tuple(routers), prefix), {}).setdefault(op["path"], auth(access(op)[0]))


def nest_recorder(builder, ledger):
    return NestRecorder(builder, ledger) if enabled("nestjs") else None


def record_library_route(ledger, api) -> None:
    """An API a library registers (swagger-ui-express, SwaggerModule.setup): a Route on the service's library router,
    whose path the library itself computed; declared handlers on the same route already won (not recorded)."""
    framework, code = api["code"]["framework"], api["code"]
    if not enabled(framework):
        return
    service = api["service"]["name"]
    router = f"library:{service}:{framework}"
    ledger.frameworks.add(framework)
    ledger.mount(Mount("root:" + router, service, None, router, [], None, kind="root"))
    route = ledger.route(Route(f"{code['file']}:{code['line']}:{api['method']}:{api['path']}@{router}", framework, router,
                               api["method"], [Literal(api["path"])], Location(code["file"], code["line"])))
    route.auth.setdefault(chain_key((router,), ""), {})[api["path"]] = auth(code.get("access"), code.get("auth_evidence"))
