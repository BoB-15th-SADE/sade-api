"""Extract Java HTTP client call facts from parsed Java expressions."""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlparse

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.application_context import ApplicationContext
from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, JavaSymbols, _PARSER, _annotation_attribute, _annotations, _join_path,
    _literal_strings, _mapping, _receiver_binding, _receiver_type, _resolve_class, _text, _walk,
    configuration_property_key, value_property,
)


@dataclass
class HttpCallFact:
    method: str | None
    library: str
    address: str | None
    property_key: str | None
    suffix: str
    path_known: bool
    evidence: list[dict]
    base_url: str | None = None
    base_property_key: str | None = None
    hint: str | None = None
    service_name: str | None = None
    base_from_bean: bool = False


def _relative_address(value: str) -> bool:
    try:
        return not urlparse(value).scheme
    except ValueError:
        return False


def _property_key(expression: Node, owner: JavaClass, method: JavaMethod,
                  classes: dict[tuple[str, str], JavaClass]) -> str | None:
    if expression.type == "identifier":
        return value_property(owner, _text(expression, owner.source))
    if expression.type != "method_invocation":
        return None
    receiver = expression.child_by_field_name("object")
    type_name = _receiver_type(owner, method, receiver, owner.source) if receiver else None
    clazz = _resolve_class(classes, owner, type_name) if type_name else None
    name = _text(expression.child_by_field_name("name"), owner.source)
    return configuration_property_key(clazz, name) if clazz else None


def _jdk_type(owner: JavaClass, type_name: str | None, qualified: str) -> bool:
    if not type_name:
        return False
    return type_name == qualified or (
        type_name == qualified.rsplit(".", 1)[-1]
        and owner.imports.get(type_name) == qualified
    )


def _jdk_request_type(owner: JavaClass, type_name: str | None) -> bool:
    return _jdk_type(owner, type_name, "java.net.http.HttpRequest")


def _jdk_builder_type(owner: JavaClass, type_name: str | None) -> bool:
    return type_name == "java.net.http.HttpRequest.Builder" or (
        type_name == "HttpRequest.Builder"
        and owner.imports.get("HttpRequest") == "java.net.http.HttpRequest"
    )


def _jdk_client_receiver(receiver: Node, owner: JavaClass, method: JavaMethod) -> bool:
    if _jdk_type(owner, _receiver_type(owner, method, receiver, owner.source), "java.net.http.HttpClient"):
        return True
    if receiver.type != "method_invocation":
        return False
    name = _text(receiver.child_by_field_name("name"), owner.source)
    source = receiver.child_by_field_name("object")
    if name == "newHttpClient":
        return _jdk_type(owner, _text(source, owner.source), "java.net.http.HttpClient")
    return bool(name == "build" and source and source.type == "method_invocation"
                and _text(source.child_by_field_name("name"), owner.source) == "newBuilder"
                and _jdk_type(owner, _text(source.child_by_field_name("object"), owner.source),
                              "java.net.http.HttpClient"))


def _conditional(node: Node, method: JavaMethod) -> bool:
    ancestor = node.parent
    while ancestor is not None and ancestor != method.node:
        if ancestor.type in {"if_statement", "switch_expression", "switch_statement",
                             "for_statement", "enhanced_for_statement", "while_statement",
                             "do_statement", "conditional_expression", "lambda_expression"}:
            return True
        ancestor = ancestor.parent
    return False


def _local_value(name: str, before: int, method: JavaMethod,
                 owner: JavaClass) -> tuple[Node, int] | None:
    body = method.node.child_by_field_name("body")
    if body is None:
        return None
    declarations = [(node, variable) for node in _walk(body)
                    if node.type == "local_variable_declaration" and node.start_byte < before
                    for variable in node.named_children if variable.type == "variable_declarator"
                    and _text(variable.child_by_field_name("name"), owner.source) == name]
    if len(declarations) != 1 or _conditional(declarations[0][0], method):
        return None
    declaration, variable = declarations[0]
    writes = [variable.child_by_field_name("value")]
    writes += [node.child_by_field_name("right") for node in _walk(body)
               if node.type == "assignment_expression" and node.start_byte < before
               and _text(node.child_by_field_name("left"), owner.source) == name
               and not _conditional(node, method)]
    if any(node.type == "assignment_expression" and node.start_byte < before
           and _text(node.child_by_field_name("left"), owner.source) == name
           and _conditional(node, method) for node in _walk(body)):
        return None
    values = [value for value in writes if value is not None]
    if len(values) != 1:
        return None
    return values[0], declaration.start_byte


_PROXY_FACTORY = "org.springframework.web.service.invoker.HttpServiceProxyFactory"
_REST_CLIENT = "org.springframework.web.client.RestClient"
_WEB_CLIENT = "org.springframework.web.reactive.function.client.WebClient"
_EXCHANGE_PACKAGE = "org.springframework.web.service.annotation"
_EXCHANGE = {"HttpExchange", "GetExchange", "PostExchange", "PutExchange", "PatchExchange", "DeleteExchange"}


def _spring_type(owner: JavaClass, written: str, qualified: str) -> bool:
    return (written == qualified or owner.imports.get(written) == qualified or
            any(prefix + "." + written == qualified for prefix in owner.wildcard_imports))


def _invocation(node: Node | None, owner: JavaClass) -> tuple[str, Node | None, list[Node]]:
    if node is None or node.type != "method_invocation":
        return "", None, []
    args = node.child_by_field_name("arguments")
    return (_text(node.child_by_field_name("name"), owner.source), node.child_by_field_name("object"),
            list(args.named_children) if args else [])


def _bound_expression(node: Node | None, owner: JavaClass, method: JavaMethod) -> Node | None:
    while node is not None and node.type == "identifier":
        bound = _local_value(_text(node, owner.source), node.start_byte, method, owner)
        if not bound or bound[0].start_byte >= node.start_byte:
            break
        node = bound[0]
    return node


def _returned_expression(method: JavaMethod) -> Node | None:
    body = method.node.child_by_field_name("body")
    if body is None:
        return None
    returns = [node for node in _walk(body) if node.type == "return_statement"]
    if len(returns) != 1 or returns[0].parent != body or len(returns[0].named_children) != 1:
        return None
    return returns[0].named_children[0]


def _configured_base(node: Node, owner: JavaClass, method: JavaMethod, classes: dict,
                     constants: JavaSymbols) -> tuple[str | None, str | None, list[dict]]:
    expression = _bound_expression(node, owner, method)
    value = constants.value(expression, owner.source, owner)
    key = None
    if value is None and expression.type == "identifier":
        value = next((values[0] for name, _, annotations in method.params if name == _text(expression, owner.source)
                      for annotation, raw, _ in annotations if annotation == "Value"
                      and len(values := _literal_strings(raw)) == 1), None)
    if value is None:
        key = _property_key(expression, owner, method, classes)
    return value, key, [owner.source_ref(node.start_point.row + 1)]


def _builder_base(node: Node | None, owner: JavaClass) -> tuple[Node | None, Node | None]:
    """Only read fluent settings on the builder being used. A custom URI factory can replace its base URL."""
    base = None
    while node is not None and node.type == "method_invocation":
        name, receiver, args = _invocation(node, owner)
        if name == "builder" and not args:
            return node, base
        if name == "baseUrl" and len(args) == 1 and base is None:
            base = args[0]
        elif name not in {"requestFactory", "defaultHeader", "defaultHeaders", "messageConverters",
                         "requestInterceptor", "requestInterceptors", "requestInitializer", "defaultStatusHandler"}:
            return None, None
        node = receiver
    return node, base


def _client_base_expression(client: Node | None, client_type: str, owner: JavaClass, method: JavaMethod
                            ) -> tuple[Node | None, bool]:
    """Return the declared base expression and whether an untouched injected builder supplies its defaults."""
    name, receiver, args = _invocation(_bound_expression(client, owner, method), owner)
    if name == "create" and len(args) == 1 and _spring_type(owner, _text(receiver, owner.source), client_type):
        return args[0], False
    if name != "build" or args:
        return None, False
    root, base = _builder_base(receiver, owner)
    if root is None:
        return None, False
    if root.type == "method_invocation":
        _, client_owner, _ = _invocation(root, owner)
        return (base if _spring_type(owner, _text(client_owner, owner.source), client_type) else None), False
    root_name = _text(root, owner.source)
    builder_type = client_type.rsplit(".", 1)[-1] + ".Builder"
    injected = any(pname == root_name and kind in {builder_type, client_type + ".Builder"} and not annotations
                   for pname, kind, annotations in method.params)
    body = method.node.child_by_field_name("body")
    if not injected or any(node.type == "identifier" and node != root and _text(node, owner.source) == root_name
                           for node in _walk(body)):
        return None, False
    return base, base is None


def _conditional_bean(owner: JavaClass, method: JavaMethod) -> bool:
    return any(name == "Profile" or name.startswith("Conditional") for name, _, _ in
               [*owner.annotations, *method.annotations])


def _injected_field(owner: JavaClass, method: JavaMethod, receiver: Node
                    ) -> tuple[str, list[tuple[str, str, int]], dict] | None:
    """Annotations at the proven field or constructor injection point."""
    _, name = _receiver_binding(owner, method, receiver, owner.source)
    if not name or owner.node is None:
        return None
    writes = []
    for node in _walk(owner.node):
        if node.type == "variable_declarator" and node.parent.type == "field_declaration" and (
                _text(node.child_by_field_name("name"), owner.source) == name and node.child_by_field_name("value")):
            return None
        if node.type == "assignment_expression" and _text(node.child_by_field_name("left"), owner.source) in {name, f"this.{name}"}:
            writes.append(node)
    if not writes:
        annotations = owner.field_annotations.get(name, [])
        for annotation, _, line in annotations:
            if annotation in {"Autowired", "Inject", "Resource"}:
                return name, annotations, owner.source_ref(line)
        return None
    if len(writes) != 1:
        return None
    statement = writes[0].parent
    body = statement.parent if statement is not None and statement.type == "expression_statement" else None
    constructor = body.parent if body is not None and body.type == "constructor_body" else None
    if constructor is None or constructor.type != "constructor_declaration":
        return None
    constructors = [item for item in constructor.parent.named_children if item.type == "constructor_declaration"]
    if len(constructors) > 1 and not any(
            annotation in {"Autowired", "Inject"} for annotation, _, _ in _annotations(constructor, owner.source)):
        return None
    assigned = writes[0].child_by_field_name("right")
    params = constructor.child_by_field_name("parameters")
    if assigned is not None and assigned.type == "identifier" and params is not None:
        for param in params.named_children:
            if (param.type == "formal_parameter" and
                    _text(param.child_by_field_name("name"), owner.source) == _text(assigned, owner.source) and
                    _text(param.child_by_field_name("type"), owner.source) == owner.fields.get(name)):
                return name, _annotations(param, owner.source), owner.source_ref(param.start_point.row + 1)
    return None


def _bean_names(bean: JavaMethod, declaration: str) -> list[str]:
    names = _annotation_attribute(declaration, "name") or _annotation_attribute(declaration, "value")
    positional = declaration.partition("(")[2].lstrip()
    if not names and positional.startswith(('"', '{')):
        names = _literal_strings(positional)
    if not names and re.search(r"\b(?:name|value)\s*=", declaration):
        return []
    return names or [bean.name]


def _bean_profile_state(annotations: list[tuple[str, str, int]], profile_active: Callable[[str], bool | None] | None
                       ) -> bool | None:
    unknown = False
    for name, raw, _ in annotations:
        if name == "Profile":
            args = raw.partition("(")[2].rpartition(")")[0]
            values = _literal_strings(args)
            remainder = re.sub(r'"(?:\\.|[^"\\])*"', '', args).strip().removeprefix("value").lstrip()
            if not profile_active or not values or re.search(r"[^\s={},]", remainder):
                unknown = True
                continue
            states = [profile_active(value) for value in values]
            if all(state is False for state in states):
                return False
            unknown |= True not in states
        elif name.startswith("Conditional"):
            unknown = True
    return None if unknown else True


class SpringHttpClients:
    """Read Java @Bean factories for injected Spring clients and HTTP service proxies."""

    def __init__(self, classes: dict[tuple[str, str], JavaClass], constants: JavaSymbols):
        self.classes, self.constants = classes, constants
        self.beans: dict[tuple[str, str], list[tuple[JavaClass, JavaMethod]]] = {}
        self.rest_clients: dict[str, list[tuple[JavaClass, JavaMethod]]] = {}
        self.customizers: dict[str, list[tuple[JavaClass, JavaMethod]]] = {}
        self.builders: set[str] = set()
        self.implementations: set[tuple[str, str, str]] = set()
        self.factories: dict[tuple[str, int, str | None], tuple[str | None, str | None, list[dict]] | None] = {}
        for owner in classes.values():
            for name in owner.interfaces:
                if target := _resolve_class(classes, owner, name):
                    self.implementations.add((owner.module, target.module, target.qualified_name))
            if owner.language != "java":
                continue
            for methods in owner.methods.values():
                for method in methods:
                    if not any(name == "Bean" for name, _, _ in method.annotations):
                        continue
                    if _spring_type(owner, method.returns, _REST_CLIENT):
                        self.rest_clients.setdefault(owner.module, []).append((owner, method))
                    if _spring_type(owner, method.returns, _REST_CLIENT + ".Builder") or (
                            method.returns == "RestClient.Builder" and _spring_type(owner, "RestClient", _REST_CLIENT)):
                        self.builders.add(owner.module)
                    if any(_spring_type(owner, method.returns, name) for name in (
                            "org.springframework.boot.web.client.RestClientCustomizer",
                            "org.springframework.boot.restclient.RestClientCustomizer")):
                        self.customizers.setdefault(owner.module, []).append((owner, method))
                    if (target := _resolve_class(classes, owner, method.returns)) and target.kind == "interface_declaration":
                        self.beans.setdefault((target.module, target.qualified_name), []).append((owner, method))

    def restclient_base(self, owner: JavaClass, method: JavaMethod, receiver: Node, module: str,
                        application: ApplicationContext | None, profile_active: Callable[[str], bool | None] | None
                        ) -> tuple[str | None, str | None, list[dict]] | None:
        injection = _injected_field(owner, method, receiver)
        if injection is None:
            return None
        field, annotations, injection_ref = injection
        qualifier = None
        for name, raw, _ in annotations:
            if name == "Qualifier":
                values = _literal_strings(raw)
                if len(values) != 1:
                    return None
                qualifier = values[0]
            elif name == "Resource":
                values = _annotation_attribute(raw, "name")
                if not values and re.search(r"\bname\s*=", raw):
                    return None
                qualifier = values[0] if values else field
        modules = application.runtime_modules if application and application.runtime_modules is not None else {module}
        candidates = []
        for source_module in sorted(modules):
            for clazz, bean in self.rest_clients.get(source_module, ()):
                declaration, line = next((raw, line) for name, raw, line in bean.annotations if name == "Bean")
                if re.search(r"\bautowireCandidate\s*=\s*false\b", declaration):
                    continue
                if qualifier is not None:
                    names = _bean_names(bean, declaration)
                    names += [value for name, raw, _ in bean.annotations if name == "Qualifier"
                              for value in _literal_strings(raw)]
                    if qualifier not in names:
                        continue
                elif re.search(r"\bdefaultCandidate\s*=\s*false\b", declaration):
                    continue
                scanned = application.scans(clazz) if application is not None else True
                if scanned is False:
                    continue
                state = _bean_profile_state([*clazz.annotations, *bean.annotations], profile_active)
                if state is False:
                    continue
                if scanned is None or state is None:
                    return None
                candidates.append((clazz, bean, line))
        if len(candidates) > 1:
            candidates = [candidate for candidate in candidates
                          if any(name == "Primary" for name, _, _ in candidate[1].annotations)]
        if len(candidates) != 1:
            return None
        clazz, bean, line = candidates[0]
        expression, defaults = _client_base_expression(_returned_expression(bean), _REST_CLIENT, clazz, bean)
        if expression is not None:
            value, key, sources = _configured_base(expression, clazz, bean, self.classes, self.constants)
        elif defaults:
            value, key, sources = self._customizer_base(clazz.module, application)
        else:
            return None
        return value, key, [injection_ref, clazz.source_ref(line, bean.name), *sources]

    def _customizer_base(self, module: str, application: ApplicationContext | None
                         ) -> tuple[str | None, str | None, list[dict]]:
        customizers = [(owner, method) for owner, method in self.customizers.get(module, ())
                       if application is None or application.scans(owner) is not False]
        if len(customizers) != 1 or module in self.builders:
            return None, None, []
        owner, method = customizers[0]
        expression = _returned_expression(method)
        if (expression is None or expression.type != "lambda_expression" or _conditional_bean(owner, method)
                or (application is not None and application.scans(owner) is not True)):
            return None, None, []
        params = expression.child_by_field_name("parameters")
        root, base = _builder_base(expression.child_by_field_name("body"), owner)
        if (root is None or root.type != "identifier" or base is None or
                _text(root, owner.source) != _text(params, owner.source).strip("() ")):
            return None, None, []
        return _configured_base(base, owner, method, self.classes, self.constants)

    def _factory(self, target: JavaClass, owner: JavaClass, method: JavaMethod, application: ApplicationContext | None
                 ) -> tuple[str | None, str | None, list[dict]] | None:
        result = _returned_expression(method)
        name, receiver, args = _invocation(result, owner)
        if name != "createClient" or len(args) != 1 or args[0].type != "class_literal":
            return None
        if _resolve_class(self.classes, owner, _text(args[0], owner.source).removesuffix(".class")) is not target:
            return None
        factory = _bound_expression(receiver, owner, method)
        name, receiver, args = _invocation(factory, owner)
        if name != "build" or args:
            return None
        name, receiver, args = _invocation(_bound_expression(receiver, owner, method), owner)
        if name not in {"builderFor", "builder"} or len(args) != 1 or not _spring_type(
                owner, _text(receiver, owner.source), _PROXY_FACTORY):
            return None
        adapter = _bound_expression(args[0], owner, method)
        name, receiver, args = _invocation(adapter, owner)
        adapters = {"org.springframework.web.client.support.RestClientAdapter": _REST_CLIENT,
                    "org.springframework.web.reactive.function.client.support.WebClientAdapter": _WEB_CLIENT}
        client_type = next((client for qualified, client in adapters.items()
                            if _spring_type(owner, _text(receiver, owner.source), qualified)), None)
        if client_type is None or name not in {"create", "forClient"} or len(args) != 1:
            return None
        evidence = [owner.source_ref(result.child_by_field_name("name").start_point.row + 1, method.name)]
        base, use_builder_defaults = _client_base_expression(args[0], client_type, owner, method)
        if base is not None:
            value, key, sources = _configured_base(base, owner, method, self.classes, self.constants)
            return value, key, evidence + sources
        if use_builder_defaults and client_type == _REST_CLIENT:
            value, key, sources = self._customizer_base(owner.module, application)
            return value, key, evidence + sources
        return None, None, evidence

    def call(self, target: JavaClass, matches: list[JavaMethod], call_ref: dict, owner: JavaClass,
             method: JavaMethod, receiver: Node | None, module: str,
             application: ApplicationContext | None) -> HttpCallFact | None:
        if receiver is None or target.kind != "interface_declaration" or len(matches) != 1:
            return None
        key = (target.module, target.qualified_name)
        beans = [(clazz, bean) for clazz, bean in self.beans.get(key, ())
                 if clazz.module == module and (application is None or application.scans(clazz) is True)]
        if (len(beans) != 1 or (module, *key) in self.implementations or _conditional_bean(*beans[0])
                or not _injected_field(owner, method, receiver)):
            return None
        bean_owner, bean = beans[0]
        bean_key = (bean_owner.file, bean.node.start_byte, application.source_file if application else None)
        if bean_key not in self.factories:
            self.factories[bean_key] = self._factory(target, bean_owner, bean, application)
        if (factory := self.factories[bean_key]) is None:
            return None
        declaration = matches[0]

        def exchanges(annotations):
            return [(name, raw, line) for name, raw, line in annotations if name in _EXCHANGE and _spring_type(
                target, raw.split("(", 1)[0].lstrip("@").strip(), _EXCHANGE_PACKAGE + "." + name)]

        annotations = exchanges(declaration.annotations)
        if len(annotations) != 1:
            return None
        mappings = _mapping(annotations, self.constants, owner=target)
        type_mappings = _mapping(exchanges(target.annotations), self.constants, owner=target) or [("*", "")]
        verb, path = mappings[0] if len(mappings) == 1 else (None, None)
        type_verb, prefix = type_mappings[0] if len(type_mappings) == 1 else (None, None)
        if verb == "*":
            verb = type_verb if type_verb != "*" else None
        if any(target.imports.get(kind, kind) == "org.springframework.http.HttpMethod"
               for _, kind, _ in declaration.params):
            verb = None
        if any(target.imports.get(kind, kind) in {"java.net.URI", "org.springframework.web.util.UriBuilderFactory"}
               for _, kind, _ in declaration.params):
            path = None       # a method argument can replace the URL or the client's base URL
        if path is not None and _relative_address(path):
            path = (prefix.rstrip("/") + "/" + path.lstrip("/") if prefix and not _relative_address(prefix)
                    else _join_path(prefix, path))
        base, key, sources = factory
        return HttpCallFact(verb, "HttpServiceProxyFactory", path, None, "", path is not None,
                            [call_ref, target.source_ref(annotations[0][2], declaration.name), *sources], base, key)


def _jdk_uri(expression: Node, owner: JavaClass, method: JavaMethod,
             classes: dict[tuple[str, str], JavaClass], constants: JavaSymbols,
             evidence: list[dict],
             seen_helpers: frozenset[str] = frozenset()
             ) -> tuple[str | None, str | None, bool]:
    local_type = _receiver_type(owner, method, expression, owner.source) if expression.type == "identifier" else None
    if _jdk_type(owner, local_type, "java.net.URI") or local_type in {"String", "java.lang.String"}:
        bound = _local_value(_text(expression, owner.source), expression.start_byte, method, owner)
        if bound and bound[0].start_byte != expression.start_byte:
            evidence.append(owner.source_ref(bound[0].start_point.row + 1))
            return _jdk_uri(bound[0], owner, method, classes, constants, evidence, seen_helpers)
    if expression.type == "method_invocation" and (
        _text(expression.child_by_field_name("name"), owner.source) == "create"
        and _jdk_type(owner, _text(expression.child_by_field_name("object"), owner.source), "java.net.URI")
    ):
        args = expression.child_by_field_name("arguments")
        if args and args.named_children:
            return _jdk_uri(args.named_children[0], owner, method, classes, constants, evidence, seen_helpers)
    if expression.type == "method_invocation":
        helper = _text(expression.child_by_field_name("name"), owner.source)
        receiver = _text(expression.child_by_field_name("object"), owner.source)
        args = expression.child_by_field_name("arguments")
        matches = [candidate for candidate in owner.methods.get(helper, []) if not candidate.params]
        if receiver in {"", "this"} and not (args and args.named_children) and helper not in seen_helpers and len(matches) == 1:
            body = matches[0].node.child_by_field_name("body")
            returns = [node for node in body.named_children if node.type == "return_statement"] if body else []
            if len(returns) == 1 and returns[0].named_children:
                evidence.append(owner.source_ref(returns[0].start_point.row + 1, helper))
                return _jdk_uri(returns[0].named_children[0], owner, matches[0], classes, constants, evidence,
                                seen_helpers | {helper})
    value = constants.value(expression, owner.source, owner)
    if value is not None:
        return value, None, True
    property_key = _property_key(expression, owner, method, classes)
    if property_key:
        return None, property_key, True
    # A dynamic query cannot change a fully declared host and path.
    parts: list[Node] = []
    def flatten(node: Node | None) -> None:
        if node is None:
            return
        if node.type == "binary_expression" and _text(node.child_by_field_name("operator"), owner.source) == "+":
            flatten(node.child_by_field_name("left"))
            flatten(node.child_by_field_name("right"))
        else:
            parts.append(node)
    flatten(expression)
    prefix = ""
    for part in parts:
        literal = constants.value(part, owner.source, owner)
        if literal is None:
            break
        prefix += literal
    try:
        parsed = urlparse(prefix)
    except ValueError:
        return None, None, False
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname
            or not any(mark in prefix.split("://", 1)[-1] for mark in "/?#")):
        return None, None, False
    if "?" in prefix:
        return parsed._replace(query="", fragment="").geturl(), None, True
    return parsed._replace(path="", query="", fragment="").geturl(), None, False


def _jdk_builder(expression: Node, before: int, owner: JavaClass, method: JavaMethod,
                 classes: dict[tuple[str, str], JavaClass], constants: JavaSymbols,
                 evidence: list[dict], seen: set[str] | None = None) -> dict | None:
    seen = seen or set()
    if expression.type == "identifier":
        name = _text(expression, owner.source)
        if name in seen or not _jdk_builder_type(owner, _receiver_type(owner, method, expression, owner.source)):
            return None
        bound = _local_value(name, before, method, owner)
        if bound is None:
            return None
        initial, start = bound
        state = _jdk_builder(initial, before, owner, method, classes, constants, evidence, seen | {name})
        if state is None:
            return None
        evidence.append(owner.source_ref(initial.start_point.row + 1))
        body = method.node.child_by_field_name("body")
        applied: set[tuple[int, int]] = set()
        for call in sorted((node for node in _walk(body) if node.type == "method_invocation"
                            and start < node.start_byte < before),
                           key=lambda node: node.start_byte):
            chain = []
            current = call
            while current is not None and current.type == "method_invocation":
                receiver = current.child_by_field_name("object")
                if receiver is None:
                    break
                chain.append(current)
                if receiver.type == "identifier":
                    if _text(receiver, owner.source) == name:
                        for step in reversed(chain):
                            if _text(step.child_by_field_name("name"), owner.source) in {"copy", "build"}:
                                break
                            key = (step.start_byte, step.end_byte)
                            if key not in applied:
                                _jdk_builder_set(state, step, owner, method, classes, constants, evidence)
                                applied.add(key)
                    break
                current = receiver
        return state
    if expression.type != "method_invocation":
        return None
    name = _text(expression.child_by_field_name("name"), owner.source)
    receiver = expression.child_by_field_name("object")
    if name == "newBuilder" and _jdk_request_type(owner, _text(receiver, owner.source)):
        state = {"method": "GET", "address": None, "property_key": None,
                 "path_known": False, "hint": None}
        args = expression.child_by_field_name("arguments")
        if args and len(args.named_children) == 1:
            _jdk_builder_set(state, expression, owner, method, classes, constants, evidence)
        elif args and len(args.named_children) > 1:
            state.update(method=None, hint=f"Copied request unresolved at {owner.file}:{expression.start_point.row + 1}")
        return state
    if name == "copy":
        return None
    state = _jdk_builder(receiver, before, owner, method, classes, constants, evidence, seen) if receiver else None
    if state is not None:
        _jdk_builder_set(state, expression, owner, method, classes, constants, evidence)
    return state


def _jdk_builder_set(state: dict, call: Node, owner: JavaClass, method: JavaMethod,
                     classes: dict[tuple[str, str], JavaClass], constants: JavaSymbols,
                     evidence: list[dict]) -> None:
    name = _text(call.child_by_field_name("name"), owner.source)
    args = call.child_by_field_name("arguments")
    first = args.named_children[0] if args and args.named_children else None
    if name in {"uri", "newBuilder"} and first is not None:
        address, key, path_known = _jdk_uri(first, owner, method, classes, constants, evidence)
        state.update(address=address, property_key=key, path_known=path_known,
                     hint=("Property " + key if key else None) if address or key
                     else f"URI unresolved at {owner.file}:{call.start_point.row + 1}")
    elif name in {"GET", "POST", "PUT", "DELETE", "HEAD"}:
        state["method"] = name
    elif name == "method" and first is not None:
        state["method"] = constants.value(first, owner.source, owner)
    else:
        return
    if _conditional(call, method):
        if name in {"uri", "newBuilder"}:
            state.update(address=None, property_key=None, path_known=False,
                         hint=f"Conditional URI at {owner.file}:{call.start_point.row + 1}")
        else:
            state["method"] = None
            state["hint"] = f"Conditional HTTP method at {owner.file}:{call.start_point.row + 1}"
    evidence.append(owner.source_ref(call.start_point.row + 1))


def _jdk_http_call(call: Node, owner: JavaClass, method: JavaMethod,
                   classes: dict[tuple[str, str], JavaClass], constants: JavaSymbols) -> HttpCallFact | None:
    if _text(call.child_by_field_name("name"), owner.source) not in {"send", "sendAsync"}:
        return None
    receiver = call.child_by_field_name("object")
    if receiver is None or not _jdk_client_receiver(receiver, owner, method):
        return None
    args = call.child_by_field_name("arguments")
    request = args.named_children[0] if args and args.named_children else None
    if request is None:
        return None
    evidence = [owner.source_ref(call.start_point.row + 1)]
    typed_request = False
    if request.type == "identifier":
        typed_request = _jdk_request_type(owner, _receiver_type(owner, method, request, owner.source))
        if not typed_request:
            return None
        bound = _local_value(_text(request, owner.source), call.start_byte, method, owner)
        request = bound[0] if bound else None
    if request is not None and request.type == "method_invocation" and (
        _text(request.child_by_field_name("name"), owner.source) == "build"
    ):
        builder = request.child_by_field_name("object")
        state = _jdk_builder(builder, request.start_byte, owner, method, classes, constants, evidence) if builder else None
        typed_request = typed_request or state is not None or bool(builder and _jdk_builder_type(
            owner, _receiver_type(owner, method, builder, owner.source)))
    else:
        state = None
    if not typed_request:
        return None
    state = state or {"method": None, "address": None, "property_key": None,
                      "path_known": False, "hint": f"Request unresolved at {owner.file}:{call.start_point.row + 1}"}
    return HttpCallFact(state["method"], "java.net.http.HttpClient", state["address"],
                        state["property_key"], "", state["path_known"], evidence,
                        hint=state["hint"])


_REST_TEMPLATE_VERBS = {"getForObject": "GET", "getForEntity": "GET", "postForObject": "POST",
                        "postForEntity": "POST", "put": "PUT", "delete": "DELETE"}


def rest_template_verb(target_type: str, method_name: str) -> str | None:
    """The HTTP method of a RestTemplate request call (postForObject -> POST), whatever its URL argument is."""
    if target_type.split("<", 1)[0] != "RestTemplate":
        return None
    return _REST_TEMPLATE_VERBS.get(method_name)


def _http_call(target_type: str, method_name: str, call: Node, owner: JavaClass) -> HttpCallFact | None:
    methods = _REST_TEMPLATE_VERBS
    if rest_template_verb(target_type, method_name) is None:
        return None
    args = call.child_by_field_name("arguments")
    first = args.named_children[0] if args and args.named_children else None
    if first is None or first.type != "string_literal":
        return None
    urls = _literal_strings(_text(first, owner.source))
    if not urls:
        return None
    return HttpCallFact(methods[method_name], "RestTemplate", urls[0], None, "", True,
                        [owner.source_ref(call.start_point.row + 1)])


def _bean_name(owner: JavaClass, field_name: str) -> str:
    """The bean injected into a field: its @Qualifier (on the field or on the constructor parameter that sets it),
    else the field name, as Spring resolves a parameter among several beans of one type."""
    for name, raw, _ in owner.field_annotations.get(field_name, []):
        if name == "Qualifier" and (values := _literal_strings(raw)):
            return values[0]
    root = owner.node if owner.node is not None else _PARSER.parse(owner.source).root_node
    for constructor in _walk(root):
        if constructor.type != "constructor_declaration":
            continue
        params = constructor.child_by_field_name("parameters")
        body = constructor.child_by_field_name("body")
        for param in params.named_children if params else []:
            pname = _text(param.child_by_field_name("name"), owner.source)
            assigned = body is not None and any(
                node.type == "assignment_expression"
                and _text(node.child_by_field_name("left"), owner.source) in {field_name, "this." + field_name}
                and _text(node.child_by_field_name("right"), owner.source) == pname for node in _walk(body))
            if not assigned:
                continue
            for modifier in param.named_children:
                if modifier.type != "modifiers":
                    continue
                for annotation in modifier.named_children:
                    if _text(annotation.child_by_field_name("name"), owner.source) == "Qualifier":
                        values = _literal_strings(_text(annotation, owner.source))
                        if values:
                            return values[0]
            return pname
    return field_name


def _webclient_bean_base(owner: JavaClass, field_name: str, classes: dict[tuple[str, str], JavaClass],
                         constants: JavaSymbols) -> tuple[str | None, str | None, dict] | None:
    """(base URL, base URL property key, evidence) of the one @Bean WebClient method of this module that the field
    receives: .baseUrl("http://…") or .baseUrl(param) with @Value("${key}") on the parameter."""
    bean = _bean_name(owner, field_name)
    found = []
    for (module, _), clazz in classes.items():
        if module != owner.module:
            continue
        for declaration in clazz.methods.get(bean, []):
            if declaration.returns.rsplit(".", 1)[-1] != "WebClient" or not any(
                    name == "Bean" for name, _, _ in declaration.annotations):
                continue
            body = declaration.node.child_by_field_name("body")
            calls = [node for node in _walk(body) if node.type == "method_invocation"
                     and _text(node.child_by_field_name("name"), clazz.source) == "baseUrl"] if body else []
            if len(calls) != 1:
                continue
            args = calls[0].child_by_field_name("arguments")
            first = args.named_children[0] if args and args.named_children else None
            if first is None:
                continue
            value = constants.value(first, clazz.source, clazz)
            key = None
            if first.type == "identifier":
                for pname, _, annotations in declaration.params:
                    if pname != _text(first, clazz.source):
                        continue
                    for name, raw, _ in annotations:
                        values = _literal_strings(raw) if name == "Value" else []
                        match = re.fullmatch(r"\$\{([A-Za-z0-9_.-]+)(?::[^}]*)?\}", values[0]) if len(values) == 1 else None
                        key = match.group(1) if match else key
            try:
                valid = bool(value and urlparse(value).scheme in {"http", "https"})
            except ValueError:
                valid = False
            if valid or key:
                found.append((value if valid else None, key, clazz.source_ref(calls[0].start_point.row + 1)))
    return found[0] if len(found) == 1 else None


def _webclient_call(call: Node, owner: JavaClass, method: JavaMethod,
                    constants: JavaSymbols,
                    classes: dict[tuple[str, str], JavaClass] | None = None) -> HttpCallFact | None:
    if _text(call.child_by_field_name("name"), owner.source) != "uri":
        return None
    chain = call.child_by_field_name("object")
    for _ in range(8):
        if chain is None or chain.type != "method_invocation":
            return None
        verb = _text(chain.child_by_field_name("name"), owner.source).upper()
        receiver = chain.child_by_field_name("object")
        if verb in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} and receiver is not None:
            inline_client = (receiver.type == "method_invocation"
                             and _text(receiver.child_by_field_name("name"), owner.source) == "create"
                             and _text(receiver.child_by_field_name("object"), owner.source).rsplit(".", 1)[-1] == "WebClient")
            if not inline_client and (_receiver_type(owner, method, receiver, owner.source) or "").rsplit(".", 1)[-1] != "WebClient":
                return None
            args = call.child_by_field_name("arguments")
            first = args.named_children[0] if args and args.named_children else None
            address = constants.value(first, owner.source, owner) if first else None
            evidence = [owner.source_ref(call.start_point.row + 1)]
            base_url = None
            if inline_client and address and _relative_address(address):
                base_args = receiver.child_by_field_name("arguments")
                base_first = base_args.named_children[0] if base_args and base_args.named_children else None
                base = constants.value(base_first, owner.source, owner) if base_first else None
                if base and urlparse(base).scheme in {"http", "https"}:
                    base_url = base
            if address and _relative_address(address) and receiver.type == "identifier":
                field_name = _text(receiver, owner.source)
                roots = _PARSER.parse(owner.source).root_node
                bases = []
                for declaration in _walk(roots):
                    if (declaration.type != "variable_declarator" or declaration.parent is None
                            or declaration.parent.type != "field_declaration"
                            or _text(declaration.child_by_field_name("name"), owner.source) != field_name):
                        continue
                    value = declaration.child_by_field_name("value")
                    for invocation in _walk(value) if value else []:
                        name = _text(invocation.child_by_field_name("name"), owner.source)
                        if invocation.type != "method_invocation" or name not in {"create", "baseUrl"}:
                            continue
                        if name == "create" and _text(invocation.child_by_field_name("object"), owner.source).rsplit(".", 1)[-1] != "WebClient":
                            continue
                        base_args = invocation.child_by_field_name("arguments")
                        base_first = base_args.named_children[0] if base_args and base_args.named_children else None
                        base = constants.value(base_first, owner.source, owner) if base_first else None
                        if base and urlparse(base).scheme in {"http", "https"}:
                            bases.append((base, declaration.start_point.row + 1))
                if len(bases) == 1:
                    base_url = bases[0][0]
                    evidence.append(owner.source_ref(bases[0][1]))
                elif not bases and classes and field_name in owner.fields:
                    # a field the constructor receives: the WebClient built by a @Bean method
                    bean = _webclient_bean_base(owner, field_name, classes, constants)
                    if bean is not None:
                        evidence.append(bean[2])
                        return HttpCallFact(verb, "WebClient", address, None, "", True, evidence,
                                            base_url=bean[0], base_property_key=bean[1])
            return HttpCallFact(verb, "WebClient", address, None, "", address is not None,
                                evidence, base_url=base_url)
        chain = receiver
    return None


def _restclient_call(call: Node, owner: JavaClass, method: JavaMethod,
                     classes: dict[tuple[str, str], JavaClass], constants: JavaSymbols, *,
                     bean_base: Callable[[Node], tuple[str | None, str | None, list[dict]] | None] | None = None
                     ) -> HttpCallFact | None:
    if _text(call.child_by_field_name("name"), owner.source) != "uri":
        return None
    chain = call.child_by_field_name("object")
    verb = None
    client_receiver = inline_client = None
    for _ in range(8):
        if chain is None or chain.type != "method_invocation":
            break
        candidate = _text(chain.child_by_field_name("name"), owner.source).upper()
        receiver = chain.child_by_field_name("object")
        if candidate in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} and receiver is not None:
            if _receiver_type(owner, method, receiver, owner.source) in {"RestClient", _REST_CLIENT}:
                verb = candidate
                client_receiver = receiver
                break
            if (receiver.type == "method_invocation"            # RestClient.create(..).post(): a client made in place
                    and _text(receiver.child_by_field_name("name"), owner.source) == "create"
                    and _text(receiver.child_by_field_name("object"), owner.source) in {"RestClient", _REST_CLIENT}):
                verb = candidate
                inline_client = receiver
                break
        chain = receiver
    if verb is None:
        return None
    arguments = call.child_by_field_name("arguments")
    argument = arguments.named_children[0] if arguments and arguments.named_children else None
    if argument is None:
        return None
    evidence = [owner.source_ref(call.start_point.row + 1)]
    expression = argument
    if argument.type == "identifier":
        variable = _text(argument, owner.source)
        body = method.node.child_by_field_name("body")
        declarations = [node for node in _walk(body) if node.type == "variable_declarator"
                        and node.start_byte < call.start_byte
                        and _text(node.child_by_field_name("name"), owner.source) == variable] if body else []
        if len(declarations) == 1 and declarations[0].child_by_field_name("value"):
            expression = declarations[0].child_by_field_name("value")
            evidence.append(owner.source_ref(declarations[0].start_point.row + 1))
    # A local helper may return the URI builder expression. Follow only one
    # unambiguous method in the declaring class; do not evaluate arbitrary Java.
    visited_helpers: set[str] = set()
    for _ in range(3):
        if expression.type != "method_invocation" or any(
            _text(node.child_by_field_name("name"), owner.source) == "fromUriString"
            for node in _walk(expression) if node.type == "method_invocation"
        ):
            break
        helper_name = _text(expression.child_by_field_name("name"), owner.source)
        helper_args = expression.child_by_field_name("arguments")
        arity = len(helper_args.named_children) if helper_args else 0
        helpers = [candidate for candidate in owner.methods.get(helper_name, [])
                   if len(candidate.params) == arity]
        if helper_name in visited_helpers or len(helpers) != 1:
            break
        visited_helpers.add(helper_name)
        helper_body = helpers[0].node.child_by_field_name("body")
        returns = [node for node in _walk(helper_body) if node.type == "return_statement"] if helper_body else []
        if len(returns) != 1 or not returns[0].named_children:
            break
        expression = returns[0].named_children[0]
        evidence.append(owner.source_ref(returns[0].start_point.row + 1, helper_name))
    url = None
    hint = None
    property_key = None
    path_known = True
    paths: list[str] = []

    def path_template(node: Node, dynamic_segment: bool = False) -> str | None:
        literal = constants.value(node, owner.source, owner)
        if literal is not None:
            return literal
        if node.type == "binary_expression" and _text(node.child_by_field_name("operator"), owner.source) == "+":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left and right:
                prefix = path_template(left, True)
                suffix = path_template(right, True)
                if prefix is not None and suffix is not None:
                    return prefix + suffix
        if dynamic_segment and node.type == "identifier":
            name = _text(node, owner.source)
            if name in {param_name for param_name, _, _ in method.params}:
                return "{" + name + "}"
        return None
    if expression.type == "string_literal":
        url = json.loads(_text(expression, owner.source))
    elif (constant_url := constants.value(expression, owner.source, owner)) is not None:
        url = constant_url
    else:
        invocations = [node for node in _walk(expression) if node.type == "method_invocation"]
        base = next((node for node in invocations
                     if _text(node.child_by_field_name("name"), owner.source) == "fromUriString"), None)
        if base:
            base_args = base.child_by_field_name("arguments")
            base_value = base_args.named_children[0] if base_args and base_args.named_children else None
            if base_value and base_value.type == "string_literal":
                url = json.loads(_text(base_value, owner.source))
            elif base_value:
                key = _property_key(base_value, owner, method, classes)
                if key:
                    property_key = key
                    hint = "Property " + key
            for node in sorted(invocations, key=lambda item: item.end_byte):
                if _text(node.child_by_field_name("name"), owner.source) != "path":
                    continue
                args = node.child_by_field_name("arguments")
                first = args.named_children[0] if args and args.named_children else None
                value = path_template(first) if first else None
                if value is not None:
                    paths.append(value)
                else:
                    path_known = False
    base_url = None
    base_property_key = None
    base_from_bean = False
    if url and _relative_address(url) and inline_client is not None:
        base_args = inline_client.child_by_field_name("arguments")
        base_first = base_args.named_children[0] if base_args and base_args.named_children else None
        base = constants.value(base_first, owner.source, owner) if base_first else None
        if base and urlparse(base).scheme in {"http", "https"}:
            base_url = base
    if url and _relative_address(url) and client_receiver is not None:
        field_name = _text(client_receiver, owner.source).removeprefix("this.")
        roots = _PARSER.parse(owner.source).root_node
        bases = []
        for assignment in _walk(roots):
            if assignment.type != "assignment_expression":
                continue
            left = _text(assignment.child_by_field_name("left"), owner.source)
            if left not in {field_name, "this." + field_name}:
                continue
            right = assignment.child_by_field_name("right")
            base_calls = [node for node in _walk(right) if node.type == "method_invocation"
                          and _text(node.child_by_field_name("name"), owner.source) == "baseUrl"] if right else []
            for base_call in base_calls:
                args = base_call.child_by_field_name("arguments")
                first = args.named_children[0] if args and args.named_children else None
                value = constants.value(first, owner.source, owner) if first else None
                key = _property_key(first, owner, method, classes) if first else None
                try:
                    valid_base = bool(value and urlparse(value).scheme in {"http", "https"})
                except ValueError:
                    valid_base = False
                if valid_base or key:
                    bases.append((value, key, assignment.start_point.row + 1))
        if len(bases) == 1:
            base_url = bases[0][0]
            base_property_key = bases[0][1]
            evidence.append(owner.source_ref(bases[0][2]))
        elif not bases and bean_base and (bound := bean_base(client_receiver)):
            base_url, base_property_key, sources = bound
            evidence.extend(item for item in sources if item not in evidence)
            base_from_bean = True
    return HttpCallFact(verb, "RestClient", url, property_key, "".join(paths),
                        path_known, evidence, base_url, base_property_key, hint, base_from_bean=base_from_bean)


def _feign_call(target: JavaClass, declaration: JavaMethod, call_ref: dict,
                constants: JavaSymbols) -> HttpCallFact | None:
    annotation = next(((raw, line) for name, raw, line in target.annotations if name == "FeignClient"), None)
    if annotation is None:
        return None
    mappings = _mapping(declaration.annotations, constants, owner=target)
    if len(mappings) != 1:
        return None
    method, path = mappings[0]
    base_path = _annotation_attribute(annotation[0], "path")
    path = _join_path(base_path[0] if base_path else "", path)
    url_values = _annotation_attribute(annotation[0], "url")
    if url_values:
        return HttpCallFact(method, "OpenFeign", url_values[0], None, path or "", True,
                            [call_ref, target.source_ref(annotation[1])])
    names = _annotation_attribute(annotation[0], "name") or _annotation_attribute(annotation[0], "value")
    return HttpCallFact(method, "OpenFeign", None, None, path or "", True,
                        [call_ref, target.source_ref(annotation[1])],
                        hint=f"FeignClient name={names[0]}" if names else None,
                        service_name=names[0] if names else None)
