"""Sa-Token route checks: which requests a SaReactorFilter / SaServletFilter bean or a SaInterceptor registration lets
through without a login, read the way Sa-Token runs them.

  new SaReactorFilter().addInclude("/**").setExcludeList(ignoreUrls.getUrls())
      .setAuth(obj -> { SaRouter.match(SaHttpMethod.OPTIONS).stop();
                        SaRouter.match("/admin/**", r -> StpUtil.checkLogin()); ... })

A request the include list does not take is not checked by the filter; one the exclude list takes passes it with no
login; the rest run the setAuth statements in order, and the first SaRouter.match that takes the request decides.
A statement that is not a SaRouter rule or a check (a loop, a lookup in Redis) stops the reading: the requests no
earlier rule took stay undecided. An exclude list bound from configuration (@ConfigurationProperties) is read from the
module's own configuration files, and only when no profile file sets it.
"""

import re
from dataclasses import dataclass

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.java_mapping import JavaClass, JavaMethod, _text, _walk
from sade_code_worker.scan.spring_boot.security_rules import (MATCH, NONE, PARTIAL, PathRule, _arguments, _name,
                                                                path_relation)

FILTERS = {"SaReactorFilter", "SaServletFilter"}
# StpUtil / StpLogic / a project copy (StpMemberUtil): each throws when the caller is not logged in
CHECKS = {"checkLogin", "checkRole", "checkRoleOr", "checkRoleAnd", "checkPermission", "checkPermissionOr",
          "checkPermissionAnd", "checkSafe", "checkActiveTimeout"}
LIST_FACTORIES = {"asList", "of", "newArrayList", "toList", "singletonList"}
# setBeforeAuth callbacks that only set response headers (CORS, security headers) decide nothing
BEFORE_AUTH_CALLS = {"getResponse", "getRequest", "setHeader", "addHeader", "setServer", "getMethod", "getHeader",
                     "getRequestPath", "getUrl", "equals", "equalsIgnoreCase"}


@dataclass
class SaTokenGate:
    kind: str                            # SaReactorFilter | SaServletFilter | SaInterceptor
    owner: JavaClass
    file: str
    line: int
    include: tuple[str, ...] | None      # None: not read
    exclude: tuple[str, ...] | None      # None: not read
    exclude_line: int
    rules: tuple[PathRule, ...]
    known: bool = True                   # False: a conditional bean or registration, or a check before the lists

    def decide(self, path: str, method: str) -> tuple[str, dict] | None:
        """(mode, declaration) for requests to `path`, "unknown" when not read, None when the gate does not take them."""
        here = {"file": self.file, "line": self.line}
        if not self.known or self.include is None:
            return "unknown", _declaration(self.kind, [], here)
        include = _relation(self.include, path)
        if include == NONE:
            return None
        if include == PARTIAL:
            return "unknown", _declaration(self.kind, list(self.include), here)
        if self.exclude is None:
            return "unknown", _declaration(self.kind + " exclude list", [], here)
        excluded = _relation(self.exclude, path)
        if excluded == MATCH:
            matched = [p for p in self.exclude if _relation((p,), path) == MATCH]
            return "anonymous", _declaration(self.kind + " exclude list", matched,
                                             {"file": self.file, "line": self.exclude_line})
        if excluded == PARTIAL:
            overlapping = [p for p in self.exclude if _relation((p,), path) != NONE]
            return "unknown", _declaration(self.kind + " exclude list", overlapping,
                                           {"file": self.file, "line": self.exclude_line})
        for rule in self.rules:
            if rule.mode == "skip":
                continue
            relation = rule.relation(path, method)
            if relation == NONE:
                continue
            if relation == MATCH and rule.mode != "unknown":
                return rule.mode, _declaration(rule.call, [*(sorted(rule.methods) if rule.methods else []),
                                                           *(rule.patterns or ["any path"])],
                                               {"file": rule.file, "line": rule.line})
            return "unknown", _declaration(rule.call, [], {"file": rule.file, "line": rule.line})
        return "anonymous", _declaration(self.kind + " without a check for this path", [], here)


def _relation(patterns: tuple[str, ...], path: str) -> int:
    return max((path_relation(pattern, path) for pattern in patterns), default=NONE)


def _declaration(name: str, values: list[str], source: dict) -> dict:
    return {"name": name, "values": values, "source": source}


class SaTokenRules:
    def __init__(self, classes: dict[tuple[str, str], JavaClass], strings, config=None):
        """strings(clazz, node) -> list[str] | None reads literal and constant strings; config is the ConfigIndex."""
        self.classes = classes
        self.strings = strings
        self.config = config
        self.gates: list[SaTokenGate] = []
        for clazz in classes.values():
            if clazz.dependency is not None or clazz.node is None or getattr(clazz, "language", "java") == "kotlin":
                continue
            if b"Sa" not in clazz.source:
                continue
            conditional = any(name == "Profile" or name.startswith("Conditional") for name, _, _ in clazz.annotations)
            for methods in clazz.methods.values():
                for method in methods:
                    method_conditional = conditional or any(
                        name == "Profile" or name.startswith("Conditional") for name, _, _ in method.annotations)
                    for node in _walk(method.node):
                        if node.type != "object_creation_expression":
                            continue
                        kind = _text(node.child_by_field_name("type"), clazz.source).rsplit(".", 1)[-1]
                        if kind in FILTERS:
                            self.gates.append(self._filter(clazz, method, node, kind, method_conditional))
                        elif kind == "SaInterceptor" and (gate := self._interceptor(clazz, method, node, method_conditional)):
                            self.gates.append(gate)

    # ---------- reading ----------
    def _filter(self, clazz: JavaClass, method: JavaMethod, node: Node, kind: str, conditional: bool) -> SaTokenGate:
        include: list[str] | None = []
        exclude: list[str] | None = []
        exclude_line = node.start_point.row + 1
        rules: tuple[PathRule, ...] = ()
        known = not conditional
        for call in _following(node):
            name, args = _name(call, clazz.source), _arguments(call)
            # addInclude / addExclude append; setIncludeList / setExcludeList replace the list
            if name == "addInclude":
                include = _extend(include, self._list(clazz, method, args, False))
            elif name == "setIncludeList":
                include = self._list(clazz, method, args, True)
            elif name == "addExclude":
                exclude = _extend(exclude, self._list(clazz, method, args, False))
                exclude_line = call.start_point.row + 1
            elif name == "setExcludeList":
                exclude = self._list(clazz, method, args, True)
                exclude_line = call.start_point.row + 1
            elif name == "setAuth":
                rules = self._auth(clazz, args)
            elif name == "setBeforeAuth" and any(_name(n, clazz.source) not in BEFORE_AUTH_CALLS
                                                 for arg in args for n in _walk(arg) if n.type == "method_invocation"):
                known = False        # it runs before the include and exclude lists, for every request: a call
                                     # other than setting response headers may reject requests
        return SaTokenGate(kind, clazz, clazz.file, node.start_point.row + 1,
                           tuple(include) if include is not None else None,
                           tuple(exclude) if exclude is not None else None, exclude_line, rules, known)

    def _interceptor(self, clazz: JavaClass, method: JavaMethod, node: Node, conditional: bool) -> SaTokenGate | None:
        args = _arguments(node)
        if not args:
            return None          # annotation mode (@SaCheckLogin on handlers): no route checks to read
        registration = node.parent.parent if node.parent is not None and node.parent.type == "argument_list" else None
        if registration is None or registration.type != "method_invocation" or \
                _name(registration, clazz.source) != "addInterceptor":
            return SaTokenGate("SaInterceptor", clazz, clazz.file, node.start_point.row + 1, None, None,
                               node.start_point.row + 1, (), False)
        include: list[str] | None = []
        exclude: list[str] | None = []
        exclude_line = node.start_point.row + 1
        patterns_set = False
        for call in _following(registration):
            name, call_args = _name(call, clazz.source), _arguments(call)
            if name == "addPathPatterns":
                patterns_set = True
                include = _extend(include, self._list(clazz, method, call_args, False))
            elif name == "excludePathPatterns":
                exclude = _extend(exclude, self._list(clazz, method, call_args, False))
                exclude_line = call.start_point.row + 1
        # an interceptor registered with no path patterns runs for every request
        if not patterns_set:
            include = ["/**"]
        return SaTokenGate("SaInterceptor", clazz, clazz.file, node.start_point.row + 1,
                           tuple(include) if include is not None else None,
                           tuple(exclude) if exclude is not None else None, exclude_line,
                           self._auth(clazz, args), not conditional)

    def _auth(self, clazz: JavaClass, args: list[Node]) -> tuple[PathRule, ...]:
        """The setAuth / SaInterceptor lambda as rules in order. An unread statement ends the list with a rule that
        takes every request undecided."""
        lambda_node = args[0] if len(args) == 1 and args[0].type == "lambda_expression" else None
        body = lambda_node.child_by_field_name("body") if lambda_node is not None else None
        if body is None:
            return (self._unread(clazz, args[0] if args else None),)
        statements = [n for n in body.named_children if n.type not in {"line_comment", "block_comment"}] \
            if body.type == "block" else [body]
        rules = []
        for statement in statements:
            expression = statement.named_children[0] if statement.type == "expression_statement" and \
                statement.named_children else statement
            rule = self._statement(clazz, expression)
            rules.append(rule)
            if rule.mode == "unknown":
                break
        return tuple(rules)

    def _statement(self, clazz: JavaClass, node: Node) -> PathRule:
        source = clazz.source
        line = node.start_point.row + 1
        if node.type != "method_invocation":
            return self._unread(clazz, node)
        if _name(node, source) in CHECKS and not _calls_router(node, source):
            return PathRule(None, None, "required", _text(node, source).split("(", 1)[0] + "()", clazz.file, line)
        chain = [*reversed(_receiver_chain(node)), node]
        root = chain[0]
        if _name(root, source) not in {"match", "matchMethod"} or \
                _text(root.child_by_field_name("object"), source).rsplit(".", 1)[-1] != "SaRouter":
            return self._unread(clazz, node)
        patterns: list[str] | None = None
        methods: set[str] | None = None
        check: str | None = None
        unread_check = False
        ending = None
        for call in chain:
            name = _name(call, source)
            if name in {"match", "matchMethod"}:
                if patterns is not None or methods is not None and name == "matchMethod":
                    return self._unread(clazz, node)       # several matches on one chain: all must hold
                for arg in _arguments(call):
                    if arg.type == "lambda_expression":
                        check = self._check(clazz, arg)
                        unread_check = check is None
                    elif arg.type == "field_access" and _text(arg.child_by_field_name("object"), source) \
                            .rsplit(".", 1)[-1] == "SaHttpMethod":
                        methods = (methods or set()) | {_text(arg.child_by_field_name("field"), source).upper()}
                    elif (values := self.strings(clazz, arg)) is not None:
                        if name == "matchMethod":
                            methods = (methods or set()) | {value.upper() for value in values}
                        else:
                            patterns = [*(patterns or []), *values]
                    else:
                        return self._unread(clazz, node)
            elif name == "check" and len(_arguments(call)) == 1:
                check = self._check(clazz, _arguments(call)[0])
                unread_check = check is None
            elif name in {"stop", "back"} and ending is None:
                ending = name
            else:
                return self._unread(clazz, node)     # notMatch, free, a custom matcher: which requests it takes is not read
        if unread_check or (check is None and ending == "back"):
            mode = "unknown"
        elif check:
            mode = "required"
        elif ending == "stop":
            mode = "anonymous"
        else:
            mode = "skip"
        call_name = "SaRouter.match" + (f" -> {check}()" if check else "") + (f".{ending}()" if ending else "")
        return PathRule(tuple(patterns) if patterns is not None else None,
                        frozenset(methods) if methods is not None else None, mode, call_name, clazz.file, line)

    def _check(self, clazz: JavaClass, node: Node) -> str | None:
        """The check call a `r -> StpUtil.checkLogin()` lambda makes ("StpUtil.checkLogin"), None when it is not one."""
        if node.type != "lambda_expression":
            return None
        body = node.child_by_field_name("body")
        if body is not None and body.type == "block":
            inner = [n for n in body.named_children if n.type not in {"line_comment", "block_comment"}]
            body = inner[0].named_children[0] if len(inner) == 1 and inner[0].type == "expression_statement" else None
        if body is not None and body.type == "method_invocation" and _name(body, clazz.source) in CHECKS:
            return _text(body, clazz.source).split("(", 1)[0]
        return None

    def _unread(self, clazz: JavaClass, node: Node | None) -> PathRule:
        line = node.start_point.row + 1 if node is not None else clazz.line
        return PathRule(None, None, "unknown", "unread Sa-Token statement", clazz.file, line, patterns_known=False)

    def _list(self, clazz: JavaClass, method: JavaMethod, args: list[Node], whole: bool) -> list[str] | None:
        """Strings of addInclude("/a", "/b") / setExcludeList(list): literals, constants, List.of / Arrays.asList,
        or a getter of a @ConfigurationProperties bean read from the module's configuration."""
        if whole and len(args) != 1:
            return None
        values: list[str] = []
        for arg in args:
            found = self.strings(clazz, arg)
            if found is None and arg.type == "method_invocation":
                name = _name(arg, clazz.source)
                if name in LIST_FACTORIES:
                    parts = [self.strings(clazz, item) for item in _arguments(arg)]
                    found = None if any(part is None for part in parts) else [s for part in parts for s in part]
                elif name.startswith("get") and not _arguments(arg):
                    found = self._bound_list(clazz, method, arg.child_by_field_name("object"), name[3:])
            if found is None:
                return None
            values.extend(found)
        return values

    def _bound_list(self, clazz: JavaClass, method: JavaMethod, receiver: Node | None, getter: str) -> list[str] | None:
        if self.config is None or receiver is None or receiver.type != "identifier":
            return None
        name = _text(receiver, clazz.source)
        type_name = next((param_type for param_name, param_type, _ in method.params if param_name == name), None) \
            or clazz.fields.get(name)
        if not type_name:
            return None
        type_name = type_name.split("<", 1)[0].rsplit(".", 1)[-1]
        bound = [candidate for candidate in self.classes.values()
                 if candidate.name == type_name and candidate.module == clazz.module and candidate.dependency is None]
        if len(bound) != 1:
            return None
        prefix = next((found.group(1) for annotation, raw, _ in bound[0].annotations
                       if annotation == "ConfigurationProperties"
                       and (found := re.search(r'"([^"]+)"', raw))), None)
        if not prefix or not getter:
            return None
        field_name = getter[0].lower() + getter[1:]
        keys = {f"{prefix}.{field_name}", f"{prefix}.{re.sub(r'(?<!^)(?=[A-Z])', '-', field_name).lower()}"}
        facts = [fact for fact in self.config.facts if fact.module == clazz.module and (
            fact.key in keys or any(re.fullmatch(re.escape(key) + r"\.\d+", fact.key) for key in keys))]
        if not facts or any(fact.profile is not None for fact in facts):
            return None          # not set here, or a profile file replaces the list
        files = {fact.file for fact in facts}
        if len(files) != 1:
            return None
        if len(facts) == 1 and facts[0].key in keys:
            value = facts[0].value
            return [part.strip() for part in str(value).split(",") if part.strip()] if isinstance(value, str) else None
        ordered = sorted(facts, key=lambda fact: int(fact.key.rsplit(".", 1)[1]))
        if any(not isinstance(fact.value, str) for fact in ordered):
            return None
        return [fact.value for fact in ordered]


def _extend(current: list[str] | None, more: list[str] | None) -> list[str] | None:
    return None if current is None or more is None else [*current, *more]


def _following(node: Node) -> list[Node]:
    calls = []
    while node.parent is not None and node.parent.type == "method_invocation" and \
            node.parent.child_by_field_name("object") == node:
        node = node.parent
        calls.append(node)
    return calls


def _receiver_chain(node: Node) -> list[Node]:
    calls = []
    target = node.child_by_field_name("object")
    while target is not None and target.type == "method_invocation":
        calls.append(target)
        target = target.child_by_field_name("object")
    return calls


def _calls_router(node: Node, source: bytes) -> bool:
    return any(_text(call.child_by_field_name("object"), source).endswith("SaRouter")
               for call in [node, *_receiver_chain(node)])
