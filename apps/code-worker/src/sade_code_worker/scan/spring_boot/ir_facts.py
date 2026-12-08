"""The Spring adapter's side of the shared IR (shadow mode): transcribe what the analyzer already decided into facts.

Routes: a root per service, the servlet context-path as a context-path Mount (full request path only), the Data REST
base path and addPathPrefix as Mounts, the class-level mapping as a Mount and the method-level mapping as the Route.
A `${key:default}` in a mapping or an address is a ConfigRef; its value is a Config fact resolved the way the analyzer
resolves it. Calls: one fact per HTTP call the analyzer turns into an edge, OpenFeign url / property addresses as
ConfigRef. The auth judgement is copied from the finished APIs (after gateway rules), never re-derived.
"""

import re
from contextvars import ContextVar

from sade_code_worker.scan.ir import SPRING_RECORDER, enabled
from sade_code_worker.scan.ir.facts import (PARTIAL, UNRESOLVED, Call, ConfigRef, Ledger, Literal, Location, Mount,
                                            Param, Route, Status, Unknown)
from sade_code_worker.scan.ir.paths import chain_key

_PLACEHOLDER = re.compile(r"\$\{([^{}]+)\}")
_CURRENT: ContextVar["SpringRecorder | None"] = SPRING_RECORDER


def start() -> "SpringRecorder | None":
    recorder = SpringRecorder(Ledger()) if enabled("spring") else None
    _CURRENT.set(recorder)
    return recorder


def current() -> "SpringRecorder | None":
    return _CURRENT.get()


def kept(found, record, *args):
    """`found` unchanged; in shadow mode `record(found, *args)` first notes what the analyzer did with the call."""
    if _CURRENT.get() is not None:
        record(found, *args)
    return found


def fragments(text: str | None, placeholders: bool = True) -> list:
    """`${key:default}` -> ConfigRef; without an application context Spring leaves the text as it is."""
    if text is None:
        return [Unknown("mapping is not statically known")]
    if not placeholders:
        return [Literal(text)]
    out, last = [], 0
    for match in _PLACEHOLDER.finditer(text):
        if match.start() > last:
            out.append(Literal(text[last:match.start()]))
        key, separator, default = match.group(1).partition(":")
        out.append(ConfigRef(key, default if separator else None))
        last = match.end()
    if last < len(text):
        out.append(Literal(text[last:]))
    return out


class SpringRecorder:
    def __init__(self, ledger: Ledger):
        self.ledger = ledger
        self.by_index: dict[int, Route] = {}          # API index -> Route, for the finished auth judgement
        self.services: set[str] = set()
        self.edge_calls: dict[int, str] = {}           # id(edge) -> the Call recorded for it
        ledger.frameworks.add("spring")

    # ---------- services ----------
    def service(self, service_name, module, server, config, compose) -> None:
        from sade_code_worker.scan.spring_boot.spring_config import _compose_for_module
        router = "spring:" + service_name
        if server is not None and "server.context-path" not in self.ledger.settings(service_name):
            # context-path + servlet path, as the analyzer reads them: the full request path only
            self.ledger.config(service_name, "server.context-path", server["url"])
            self.ledger.mount(Mount("context:" + router, service_name, None, router,
                                    [ConfigRef("server.context-path")], None, kind="context-path"))
        if service_name in self.services:
            return
        self.services.add(service_name)
        self.ledger.mount(Mount("root:" + router, service_name, None, router, [], None, kind="root"))
        self.ledger.config(service_name, "name", service_name)
        self.ledger.config(service_name, "language", "spring")
        self.ledger.config(service_name, "module", module)
        target = _compose_for_module(module, compose)
        if target is not None:
            self.ledger.config(service_name, "host", target.key)
            self.ledger.config(service_name, "compose", target.key)
            for network in sorted(target.networks):
                self.ledger.config(service_name, "network:" + network, target.key)
                for alias in sorted(target.aliases.get(network, set())):
                    self.ledger.config(service_name, "network:" + network, alias)
            for _, internal in target.ports:
                self.ledger.config(service_name, "port", internal)
        for fact in config.values(module, "server.port"):
            if fact.profile is None and str(fact.value).isdigit():
                self.ledger.config(service_name, "server.port", int(fact.value))

    def _resolve(self, service_name, module, key, config, compose, profiles) -> None:
        """A Config fact for a key the scan declares (value None: declared, but no single value applies)."""
        from sade_code_worker.scan.spring_boot.spring_config import resolve_property
        if key not in self.ledger.settings(service_name):
            value, sources = resolve_property(config, compose, module, key, profiles)
            if value is not None or sources:
                self.ledger.config(service_name, key, value)

    # ---------- routes ----------
    def api(self, index, api, service_name, module, mapping_path, type_path, method_path, prefix, data_rest_base,
            functional, registration_conditions, request_conditions, in_application, config, compose,
            profiles) -> None:
        """mapping_path: class + method mapping as the analyzer joined them (None: not statically known)."""
        router = "spring:" + service_name
        syntax = "spring" if in_application else "spring-raw"
        routers, steps = [router], []
        if not functional:
            if data_rest_base:
                steps.append(("data-rest", [Literal(data_rest_base)]))
            if prefix is not None:
                steps.append(("prefix:" + prefix.prefix, [Literal(prefix.prefix)]))
            if type_path and mapping_path is not None:
                steps.append((f"class:{api['code']['file']}:{type_path}", fragments(type_path, in_application)))
        if mapping_path is None:
            relative = None
        else:
            relative = mapping_path if functional or not type_path else (method_path or "")
        for label, parts in steps:
            child = routers[-1] + "|" + label
            self.ledger.mount(Mount(routers[-1] + "->" + child, service_name, routers[-1], child, parts, None,
                                    syntax=syntax))
            routers.append(child)
        path = fragments(relative, in_application)
        for part in [part for _, parts in steps for part in parts] + path:
            if isinstance(part, ConfigRef):
                self._resolve(service_name, module, part.key, config, compose, profiles)
        code = api["code"]
        route = self.ledger.route(Route(f"{code['file']}:{code['line']}:{api['method']}:{relative}@{routers[-1]}",
                                        "spring", routers[-1], api["method"] or "?", path,
                                        Location(code["file"], code["line"]),
                                        conditions=list(registration_conditions), syntax=syntax,
                                        request_conditions=dict(request_conditions or {})))
        self.by_index[index] = route

    def library(self, index, api) -> None:
        service_name = api["service"]["name"]
        router = "spring:" + service_name
        self.ledger.mount(Mount("root:" + router, service_name, None, router, [], None, kind="root"))
        code = api["code"]
        route = self.ledger.route(Route(f"{code['file']}:{code['line']}:{api['method']}:{api['path']}@library",
                                        "spring", router, api["method"] or "?",
                                        [Literal(api["path"])] if api["path"] else [Unknown("library path")],
                                        Location(code["file"], code["line"]), syntax="spring"))
        self.by_index[index] = route

    def sites(self, sink_calls: dict, edges: list[dict]) -> None:
        """The call start byte of each Call, from the analyzer's (file, call start byte) -> edge table: the key the
        privacy sinks are found by (stage 5)."""
        import dataclasses
        for (file, start), index in sink_calls.items():
            call = self.ledger.calls.get(self.edge_calls.get(id(edges[index])) or "")
            if call is not None and call.location.file == file and call.location.start_byte is None:
                self.ledger.calls[call.id] = dataclasses.replace(
                    call, location=Location(file, call.location.line, start))

    def finish(self, apis) -> Ledger:
        """The finished auth judgement of every API (gateway rules applied), carried through unchanged."""
        from sade_code_worker.scan.ir.paths import compute
        chains: dict[str, list] = {}
        for item in compute(self.ledger):
            chains.setdefault(item.route.id, []).append(chain_key(item.routers, item.prefix))
        for index, route in self.by_index.items():
            if index < len(apis):
                code = apis[index]["code"]
                for key in chains.get(route.id, []):
                    route.auth.setdefault(key, {})[apis[index]["path"]] = \
                        {"access": code.get("access"), "auth_evidence": code.get("auth_evidence")}
        _CURRENT.set(None)
        return self.ledger

    # ---------- calls ----------
    def call(self, fact, module, service_name, edge, config, compose, profiles) -> None:
        """One Call per HTTP edge the analyzer adds: address, OpenFeign url or property as fragments."""
        self.service(service_name, module, None, config, compose)
        feign_key = (f"spring.cloud.openfeign.client.config.{fact.service_name}.url"
                     if fact.library == "OpenFeign" and fact.address is None and fact.service_name else None)
        if fact.property_key:
            url = [ConfigRef(fact.property_key)]
        elif fact.library == "OpenFeign" and fact.address is None and feign_key:
            url = [ConfigRef(feign_key)]
        elif fact.address is not None:
            url = fragments(fact.address)
        else:
            url = [Unknown("the call's address is not known")]
        base = [ConfigRef(fact.base_property_key)] if fact.base_property_key else \
            fragments(fact.base_url) if fact.base_url else None
        for part in url + (base or []):
            if isinstance(part, ConfigRef):
                self._resolve_feign(service_name, module, part.key, fact, config, compose, profiles)
        where = fact.evidence[0] if fact.evidence else {"file": None, "line": None}
        if edge["to"] is None and not edge["http_call"].get("path"):
            status = Status(UNRESOLVED, "the request address is not known")
        elif any(isinstance(part, Unknown) for part in url):
            status = Status(PARTIAL, "the request address is not known")
        else:
            status = Status()
        key = fact.property_key or fact.base_property_key or None
        if edge["to"] is None and (fact.base_from_bean or fact.library == "HttpServiceProxyFactory"):
            key = None      # an unresolved base of a RestClient bean or an HTTP service proxy names no service (#142)
        call = Call(f"{service_name}:{where['file']}:{where['line']}:{fact.method}:{url!r}:{fact.suffix}", service_name,
                    "spring",
                    Location(where["file"], where["line"]), fact.method, url, fact.library, base, status,
                    path_known=fact.path_known, suffix=fact.suffix or "", service_hint=edge.get("_service_name_hint"),
                    property_key=key)
        self.edge_calls[id(edge)] = self.ledger.call(call).id

    def _resolve_feign(self, service_name, module, key, fact, config, compose, profiles) -> None:
        if key in self.ledger.settings(service_name):
            return
        if fact.library == "OpenFeign" and not fact.property_key:
            from sade_code_worker.scan.spring_boot.analyzer import _resolve_feign_property
            value, _, declared = _resolve_feign_property(key, module, config, compose, profiles)
            if value is not None or declared:     # an undeclared key stays unset: the source default applies (X1)
                self.ledger.config(service_name, key, value)
        else:
            self._resolve(service_name, module, key, config, compose, profiles)


_REST_TEMPLATE = {"getForObject": "GET", "getForEntity": "GET", "postForObject": "POST", "postForEntity": "POST",
                  "put": "PUT", "delete": "DELETE"}


def _java_fragments(node, owner, method, classes) -> list:
    """`paymentUrl + "/v1/charges"`: string literals, @Value fields as ConfigRef, anything else Unknown."""
    from sade_code_worker.scan.spring_boot.http_client import _property_key
    from sade_code_worker.scan.spring_boot.java_mapping import _literal_strings, _text
    if node.type == "parenthesized_expression" and node.named_children:
        return _java_fragments(node.named_children[0], owner, method, classes)
    if node.type == "string_literal":
        values = _literal_strings(_text(node, owner.source))
        return [Literal(values[0])] if values else [Unknown("unreadable string literal")]
    operator = node.child_by_field_name("operator")
    if node.type == "binary_expression" and operator is not None and _text(operator, owner.source) == "+":
        return _java_fragments(node.child_by_field_name("left"), owner, method, classes) + \
            _java_fragments(node.child_by_field_name("right"), owner, method, classes)
    key = _property_key(node, owner, method, classes) if method is not None else None
    if key:
        return [ConfigRef(key)]
    text = _text(node, owner.source)
    if node.type == "identifier" and method is not None and text in {name for name, _, _ in method.params}:
        return [Param(text)]                       # a handler parameter: known only when the request comes
    return [Unknown(text[:80] + " is not statically known")]


def rest_template_call(found, target_type, method_name, call, owner, method, classes, module, service_name, config,
                       compose, profiles, entry=None, via=None) -> None:
    """A RestTemplate call the analyzer did not turn into an edge (its URL is not a string literal): kept as a Call
    fact, partial, with the reason, so the shared path sees every request the code sends."""
    recorder = current()
    if found is not None or recorder is None or target_type.split("<", 1)[0] != "RestTemplate" \
            or method_name not in _REST_TEMPLATE:
        return
    args = call.child_by_field_name("arguments")
    first = args.named_children[0] if args and args.named_children else None
    url = _java_fragments(first, owner, method, classes) if first is not None else [Unknown("no URL argument")]
    recorder.service(service_name, module, None, config, compose)
    for part in url:
        if isinstance(part, ConfigRef):
            recorder._resolve(service_name, module, part.key, config, compose, profiles)
    line = call.start_point.row + 1
    # one Call per site and entry API: a helper several handlers reach sends one request for each of them
    api = f"{entry.get('method')} {entry.get('path')}" if entry else "-"
    recorder.ledger.call(Call(f"{service_name}:{owner.file}:{line}:{call.start_byte}:{api}:dropped", service_name, "spring",
                              Location(owner.file, line, call.start_byte), _REST_TEMPLATE[method_name], url,
                              "RestTemplate", None, Status(PARTIAL, "the existing Spring analyzer reads only a string "
                                                                    "literal RestTemplate URL and drops this call"),
                              entry_api=entry, via=via))
