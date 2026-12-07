"""Find the Fastify instances and configuration code reached during startup."""

from collections import defaultdict
from dataclasses import dataclass, field
import json
import posixpath
import re

from sade_code_worker.scan.node.engine.node_eval import CallV, Ctx, ExtV, FuncV
from sade_code_worker.scan.node.engine.node_index import (
    FUNCTION_TYPES, line_of, param_patterns, string_value, strip_json_comments, text,
)


_LAUNCH = re.compile(r"(?:^|[;&|]\s*)(?:node|tsx|ts-node)\s+(?:--[\w-]+(?:=[^\s]+)?\s+)*['\"]?([\w./-]+\.[cm]?[jt]s)(?=['\"\s]|$)")
_NON_STARTUP = re.compile(r"(?:^|/)(?:tests?|__tests__|scripts|fixtures|examples)(?:/|$)|\.(?:spec|test)\.[cm]?[jt]s$")
REQUEST_HOOKS = ("onRequest", "preParsing", "preValidation", "preHandler")


@dataclass(eq=False)
class Instance:
    file: str
    line: int
    owner_file: str | None = None
    listen: list = field(default_factory=list)
    close: list = field(default_factory=list)
    request_hooks: list = field(default_factory=list)
    mode: str = "declared"
    handoff: tuple | None = None

    def evidence(self):
        result = {"kind": "functional-route", "library": "fastify", "mode": self.mode,
                  "instance": {"file": self.file, "line": self.line}}
        if self.listen:
            site = self.listen[0]
            result["listen"] = {"file": site[0], "line": site[1]}
        if self.handoff:
            file, listen, close, normal = self.handoff
            result["handoff"] = {"file": file, "standby_listen_line": listen,
                                 "standby_close_line": close, "normal_listen_line": normal}
        return result


@dataclass
class Frame:
    ctx: Ctx
    scope: object
    chain: tuple
    parameters: set = field(default_factory=set)
    aliases: dict = field(default_factory=lambda: defaultdict(set))
    returns: list = field(default_factory=list)
    values: dict = field(default_factory=dict)
    locals: dict = field(default_factory=dict)
    receivers: dict = field(default_factory=dict)


def literal_branch(node):
    condition = node.child_by_field_name("condition")
    while condition is not None and condition.type == "parenthesized_expression" and condition.named_children:
        condition = condition.named_children[0]
    if condition is not None and condition.type in {"true", "false"}:
        return node.child_by_field_name("consequence" if condition.type == "true" else "alternative")
    return node


class Startup:
    def __init__(self, reader):
        self.reader, self.ix = reader, reader.a.ix
        self.frames = []
        self.modules = {}
        self.active = set()
        self.instances = []
        self.module_values = {}

    def run(self, packages):
        for package in packages:
            if "fastify" not in package.frameworks:
                continue
            scripts = package.manifest.get("scripts")
            scripts = scripts if isinstance(scripts, dict) else {}
            roots = set()
            for script in ("start", "dev"):
                value = scripts.get(script)
                for match in _LAUNCH.finditer(value if isinstance(value, str) else ""):
                    entry = self.entry(package.directory, match[1])
                    if entry:
                        roots.add(entry)
            main = package.manifest.get("main")
            if not roots and isinstance(main, str):
                entry = self.entry(package.directory, main)
                if entry:
                    roots.add(entry)
            if not roots:
                roots.update(rel for rel in self.ix.files if (self.ix.package_of(rel) or ".") == package.directory
                             and not _NON_STARTUP.search(rel))
            for rel in sorted(roots):
                self.module(rel)
        self.classify()
        return self.frames

    def entry(self, base, path):
        rel = posixpath.normpath(posixpath.join(base, path))
        source = re.sub(r"\.js$", ".ts", rel)
        shifted = re.sub(r"(^|/)(?:dist|build)/", r"\1src/", source, count=1)
        return next((candidate for candidate in (rel, source, shifted) if candidate in self.ix.files), None)

    def module(self, rel):
        if rel in self.modules or rel not in self.ix.files or _NON_STARTUP.search(rel):
            return
        file = self.ix.files[rel]
        frame = self.modules[rel] = Frame(Ctx(file, {}), file.root, ())
        for node in file.root.named_children:
            if (node.type not in {"import_statement", "export_statement"} or
                    text(node, file.src).startswith("import type ")):
                continue
            target = self.local_module(file, node.child_by_field_name("source"))
            if target:
                self.module(target)
        self.reader.ev.begin_unit()
        self.walk(frame)

    def local_module(self, file, source):
        spec = string_value(source, file.src) if source is not None else None
        if not spec:
            return None
        target = self.ix.resolve_module(file.rel, spec)
        if isinstance(target, str) and target in self.ix.files:
            return target
        if not spec.startswith(("./", "../")):
            return None
        package = self.ix.package_of(file.rel)
        raw = self.reader.files.get(posixpath.normpath(posixpath.join(package, "tsconfig.json")))
        if raw is None:
            return None
        try:
            config = json.loads(strip_json_comments(raw))
        except ValueError:
            return None
        options = config.get("compilerOptions") if isinstance(config, dict) else None
        if not isinstance(options, dict) or not all(isinstance(options.get(name), str)
                                                     for name in ("rootDir", "outDir")):
            return None
        built = posixpath.normpath(posixpath.join(package, options["outDir"])) + "/"
        compiled = posixpath.normpath(posixpath.join(posixpath.dirname(file.rel), spec))
        if not compiled.startswith(built) or built.startswith(("/", "../")):
            return None
        root = posixpath.normpath(posixpath.join(package, options["rootDir"]))
        if (root == ".." or root.startswith(("/", "../"))
                or (package != "." and root != package and not root.startswith(package + "/"))):
            return None
        name = compiled[len(built):]
        relative = posixpath.join(root, name)
        return self.entry(".", relative if name.endswith((".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"))
                          else relative + ".js")

    def binding(self, frame, node):
        file = frame.ctx.file
        return self.ix.lookup(file, node, text(node, file.src))

    def assign(self, frame, node, instance):
        target = self.binding(frame, node)
        if target is None:
            return
        name = text(node, frame.ctx.file.src)
        key = (target.file.rel, target.node.id, name)
        binding = self.modules.get(target.file.rel, frame)
        if binding is frame or target.node.parent == target.file.root or self.ix.top_decl(target.file, name) is target:
            binding.locals[key] = instance
            self.module_values[key] = instance
        else:
            frame.locals[key] = instance
        if instance is not None:
            frame.aliases[instance].add(name)

    def lookup(self, frame, node):
        target = self.binding(frame, node)
        if target is None:
            return None
        name = text(node, frame.ctx.file.src)
        if target.kind == "import" and target.imported not in {"*", "cjs"}:
            rel = self.ix.resolve_module(target.file.rel, target.spec)
            return self.exported_instance(rel, target.imported)
        key = (target.file.rel, target.node.id, name)
        return frame.locals.get(key, self.module_values.get(key))

    def exported_instance(self, rel, name):
        source = self.ix.files.get(rel) if isinstance(rel, str) else None
        exported = source.es_exports.get(name, ()) if source is not None else ()
        if exported and exported[0] == "local":
            local = exported[1]
            original = self.ix.top_decl(source, local)
            if original:
                return self.module_values.get((source.rel, original.node.id, local))
        if exported and exported[0] == "node" and rel in self.modules:
            return self.expression(self.modules[rel], exported[1])
        return None

    def expression(self, frame, node):
        node = self.reader._strip(node)
        if node is None:
            return None
        if node.type == "identifier":
            instance = self.lookup(frame, node)
            if instance is not None:
                frame.aliases[instance].add(text(node, frame.ctx.file.src))
            return instance
        if node.type == "member_expression":
            obj = node.child_by_field_name("object")
            file = frame.ctx.file
            if obj is not None and obj.type == "call_expression" and text(obj.child_by_field_name("function"), file.src) == "require":
                args = self.reader.ev.args_of(obj)
                target = self.local_module(file, args[0]) if args else None
                if target:
                    self.module(target)
                    return self.exported_instance(target, text(node.child_by_field_name("property"), file.src))
        return self.call(frame, node) if node.type == "call_expression" else None

    def call(self, frame, node):
        if node.id in frame.values:
            return frame.values[node.id]
        frame.values[node.id] = None
        file = frame.ctx.file
        fn = node.child_by_field_name("function")
        if fn is None:
            return None
        args = self.reader.ev.args_of(node)
        if fn.type == "member_expression":
            obj = fn.child_by_field_name("object")
            receiver = self.expression(frame, obj)
            if receiver is None and text(fn.child_by_field_name("property"), file.src) == "then" and args:
                pending = self.reader._value(obj, frame.ctx)
                if (isinstance(pending, CallV) and isinstance(pending.callee, ExtV)
                        and pending.callee.module == "global" and pending.callee.path in
                        {("Promise",), ("Promise", "resolve"), ("Promise", "all")}):
                    callback = self.reader._value(args[0], frame.ctx)
                    if isinstance(callback, FuncV) and callback.node is not None:
                        self.function(frame, callback, node, [])
            if receiver is not None:
                frame.receivers[node.id] = receiver
                frame.aliases.setdefault(receiver, set())
                method = text(fn.child_by_field_name("property"), file.src)
                if method == "addHook" and args:
                    event = self.reader._value(args[0], frame.ctx)
                    event = self.reader._py(event)
                    if event is None or event in REQUEST_HOOKS:
                        hook = self.reader._value(args[1], frame.ctx) if event in REQUEST_HOOKS and len(args) > 1 else None
                        receiver.request_hooks.append(hook)
                if method == "listen" or method == "close":
                    branch = node.parent
                    while branch is not None and branch != frame.scope and branch.type != "catch_clause":
                        branch = branch.parent
                    in_catch = branch is not None and branch.type == "catch_clause"
                    site = (file.rel, line_of(node), node.start_byte, in_catch,
                            tuple(re.sub(r"\s+", "", text(arg, file.src)) for arg in args),
                            (frame.scope.start_byte, frame.chain))
                    if method == "listen":
                        receiver.listen.append(site)
                    elif self.awaited_close(node, obj, frame):
                        receiver.close.append(site)
                if method in self.reader.startup_alias_methods:
                    frame.values[node.id] = receiver
                return frame.values[node.id]
        if fn.type == "identifier" and text(fn, file.src) == "require" and args:
            target = self.local_module(file, args[0])
            if target:
                self.module(target)
        target = self.reader._value(fn, frame.ctx)
        if isinstance(target, ExtV) and target.module == "fastify" and tuple(target.path) in {
                (), ("default",), ("fastify",), ("Fastify",)}:
            instance = Instance(file.rel, line_of(node), frame.chain[0][0] if frame.chain else file.rel)
            self.instances.append(instance)
            frame.values[node.id] = instance
        elif isinstance(target, FuncV) and target.node is not None:
            frame.values[node.id] = self.function(frame, target, node, args)
        return frame.values[node.id]

    def awaited_close(self, node, receiver, frame):
        cur = node.parent
        if cur is None or cur.type != "await_expression":
            return False
        file = frame.ctx.file
        name = text(self.reader._strip(receiver), file.src)
        while cur is not None and cur != frame.scope:
            if cur.type == "if_statement":
                condition = self.reader._strip(cur.child_by_field_name("condition"))
                block = cur.child_by_field_name("consequence")
                if (text(condition, file.src) != name or block is None
                        or not block.start_byte <= node.start_byte < block.end_byte):
                    return False
            if cur.type in {"for_statement", "for_in_statement", "while_statement", "do_statement", "switch_statement",
                            "try_statement"}:
                return False
            cur = cur.parent
        return True

    def function(self, parent, target, call, args):
        key = target.file.rel, target.node.start_byte
        if key in self.active or len(parent.chain) >= 16 or len(self.frames) >= 2000:
            return None
        body = target.node.child_by_field_name("body")
        if body is None or _NON_STARTUP.search(target.file.rel):
            return None
        instances = [self.expression(parent, arg) for arg in args]
        values = [self.reader.instance if instance is not None else self.reader._value(arg, parent.ctx)
                  for arg, instance in zip(args, instances)]
        ctx = self.reader.bind(target, values, len(parent.chain))
        chain = (*parent.chain, (parent.ctx.file.rel, call.start_byte))
        frame = Frame(ctx, body, chain, {item for item in instances if item is not None}, locals=dict(parent.locals))
        for index, param, *_ in param_patterns(target.node):
            if param is None or param.type != "identifier" or index >= len(instances) or instances[index] is None:
                continue
            name = text(param, target.file.src)
            frame.locals[(target.file.rel, target.node.id, name)] = instances[index]
        self.active.add(key)
        try:
            self.walk(frame)
        finally:
            self.active.remove(key)
        returns = set(frame.returns)
        return returns.pop() if len(returns) == 1 else None

    def walk(self, frame):
        self.frames.append(frame)
        scope = frame.scope
        if scope.type not in {"program", "statement_block"}:
            frame.returns.append(self.expression(frame, scope))
        stack = [scope]
        file = frame.ctx.file
        while stack:
            node = stack.pop()
            if node.type in FUNCTION_TYPES:
                continue
            if node.type == "if_statement":
                branch = literal_branch(node)
                if branch != node:
                    if branch is not None:
                        stack.append(branch)
                    continue
            if node.type in {"variable_declarator", "assignment_expression"}:
                left_key, right_key = ("name", "value") if node.type == "variable_declarator" else ("left", "right")
                left, right = node.child_by_field_name(left_key), node.child_by_field_name(right_key)
                if left is not None and left.type == "identifier" and right is not None:
                    self.assign(frame, left, self.expression(frame, right))
            elif node.type == "return_statement":
                value = node.named_children[0] if node.named_children else None
                frame.returns.append(self.expression(frame, value))
                if node.parent == scope:
                    break
            elif node.type == "call_expression":
                self.call(frame, node)
            stack.extend(reversed(node.named_children))

    def classify(self):
        for instance in self.instances:
            if any(not site[3] for site in instance.listen):
                instance.mode = "normal"
        for standby in self.instances:
            if len(standby.listen) != 1 or standby.handoff is not None:
                continue
            fallback = standby.listen[0]
            possible = [(normal, listen, close) for normal in self.instances if normal is not standby and len(normal.listen) == 1
                        for listen in normal.listen for close in standby.close
                        if not listen[3] and not close[3] and fallback[0] == listen[0] == close[0]
                        and fallback[5] == listen[5] == close[5]
                        and fallback[2] < close[2] < listen[2] and fallback[4] and fallback[4] == listen[4]]
            if len(possible) == 1:
                normal, listen, close = possible[0]
                handoff = (fallback[0], fallback[1], close[1], listen[1])
                if normal.handoff is None:
                    standby.mode = "standby"
                    standby.handoff = normal.handoff = handoff
