"""NestJS dependency injection behind an abstract type (6-6): which class answers `this.repository.find()` when
`repository` is declared with an abstract class or a class other providers replace.

  providers: [{ provide: UserRepository, useClass: UsersRelationalRepository }]   -> UsersRelationalRepository
  providers: [{ provide: UserRepository, useExisting: OtherRepository }]          -> OtherRepository
  no provider entry, the declared class is abstract, and exactly one class in the scan extends it -> that class
  (like Spring choosing the one implementation of an interface).
  providers: [{ provide: UserRepository, useFactory: () => cond ? new A() : new B() }] -> A and B
  providers: [{ provide: UserRepository, useValue: new A() }]                     -> A
A factory or value that is not such a `new` (or string tokens) is not followed: CALL_TARGET_UNRESOLVED. Several
candidate classes (one per persistence driver, chosen by configuration) are all followed: CALL_TARGET_SEVERAL.
"""

from collections import defaultdict
from dataclasses import dataclass, field

from sade_code_worker.scan.node.engine.node_eval import ArrV, ClassV, Const, Ctx, FuncV, InstV, MemberV, ObjV
from sade_code_worker.scan.node.engine.node_index import CLASS_TYPES, text
from sade_code_worker.scan.node.engine.node_schema import decorator_parts, decorators_of


def _key(cls: ClassV):
    return cls.file.rel, cls.node.start_byte


@dataclass
class Module:
    bindings: dict = field(default_factory=dict)
    imports: list = field(default_factory=list)
    exports: set = field(default_factory=set)


class Providers:
    def __init__(self, adapter):
        self.a, self.ev = adapter, adapter.ev
        self._map: dict | None = None
        self._subclasses: dict | None = None
        self.modules = {}
        self.owners = defaultdict(set)

    def _build(self) -> None:
        self._map, self._subclasses, classes = {}, {}, []
        for rel in sorted(self.a.ix.files):
            f = self.a.ix.files[rel]
            stack = [f.root]
            while stack:
                node = stack.pop()
                stack.extend(node.named_children)
                if node.type not in CLASS_TYPES:
                    continue
                name = node.child_by_field_name("name")
                cls = ClassV(node, f, {}, text(name, f.src) if name is not None else "")
                classes.append(cls)
                for decorator in decorators_of(node):
                    dname, args = decorator_parts(decorator, f.src)
                    if dname == "Module" and args:
                        self._module(args[0], f, _key(cls))
        for cls in classes:
            heritage = next((child for child in cls.node.children if child.type == "class_heritage"), None)
            clause = heritage.named_children[0] if heritage is not None and heritage.named_children else None
            parent_node = clause.named_children[0] if clause is not None and clause.named_children else None
            if parent_node is None or clause.type != "extends_clause":
                continue
            try:
                parent = self.ev.deref(self.ev.ev(parent_node, Ctx(cls.file, {})))
            except Exception:
                continue
            if isinstance(parent, ClassV):
                self._subclasses.setdefault(_key(parent), []).append(cls)

    def _refs(self, node, f, conditional=False, depth=0):
        """Resolve module classes without collapsing two possible branches into a single registration."""
        if node is None or depth > 12:
            return
        if not hasattr(node, "type"):
            for item in node.items if isinstance(node, ArrV) else [node]:
                if isinstance(item, ClassV):
                    yield _key(item), conditional
            return
        if node.type in {"array", "spread_element", "parenthesized_expression"}:
            for child in node.named_children:
                yield from self._refs(child, f, conditional, depth + 1)
            return
        if node.type == "identifier":
            binding = self.a.ix.lookup(f, node, text(node, f.src))
            if binding and binding.kind == "var" and not binding.path:
                rhs = binding.node.child_by_field_name("value")
                if rhs is not None and binding.node.parent.type == "lexical_declaration" and binding.node.parent.text.startswith(b"const "):
                    yield from self._refs(rhs, binding.file, conditional, depth + 1)
                    return
        if node.type == "ternary_expression":
            test = self.ev.deref(self.ev.ev(node.child_by_field_name("condition"), Ctx(f, {})))
            known = self.ev.truthy(test) if isinstance(test, Const) else None
            for arm, enabled in (("consequence", True), ("alternative", False)):
                if known is None or known == enabled:
                    yield from self._refs(node.child_by_field_name(arm), f, conditional or known is None, depth + 1)
            return
        if node.type == "call_expression":
            fn = self.ev.deref(self.ev.ev(node.child_by_field_name("function"), Ctx(f, {})))
            if getattr(fn, "module", None) == "@nestjs/common" and fn.path == ("forwardRef",):
                args = self.ev.args_of(node)
                if args:
                    yield from self._refs(args[0].child_by_field_name("body"), f, conditional, depth + 1)
                return
        value = self.ev.deref(self.ev.ev(node, Ctx(f, {})))
        items = value.items if isinstance(value, ArrV) else [value]
        for item in items:
            if isinstance(item, ClassV):
                yield _key(item), conditional

    def _module(self, node, f, owner) -> None:
        try:
            metadata = self.ev.deref(self.ev.ev(node, Ctx(f, {})))
        except Exception:
            return
        if not isinstance(metadata, ObjV):
            return
        module = self.modules.setdefault(owner, Module())
        for k, cond in self._refs(metadata.props.get("imports"), f):
            module.imports.append((k, cond))
        module.exports.update(k for k, _ in self._refs(metadata.props.get("exports"), f))
        for k, _ in self._refs(metadata.props.get("controllers"), f):
            self.owners[k].add(owner)
        if "providers" not in metadata.props:
            return
        providers = self.ev.deref(self.ev.obj_get(metadata, "providers"))
        for item in providers.items if isinstance(providers, ArrV) else []:
            item = self.ev.deref(item)
            if isinstance(item, ClassV):
                self.owners[_key(item)].add(owner)
            if not isinstance(item, ObjV) or "provide" not in item.props:
                continue
            token = self.ev.deref(self.ev.obj_get(item, "provide"))
            if not isinstance(token, ClassV):
                continue
            implementations = []
            for key in ("useClass", "useExisting"):
                if key in item.props:
                    implementations = [self.ev.deref(self.ev.obj_get(item, key))]
            if "useFactory" in item.props:
                implementations = self._factory_classes(self.ev.deref(self.ev.obj_get(item, "useFactory")))
            elif "useValue" in item.props:
                value = self.ev.deref(self.ev.obj_get(item, "useValue"))
                implementations = [value.cls if isinstance(value, InstV) else None]
            entry = self._map.setdefault(_key(token), [])
            for implementation in implementations or [None]:
                if isinstance(implementation, ClassV):
                    self.owners[_key(implementation)].add(owner)
                    if all(_key(existing) != _key(implementation) for existing in entry if existing is not None):
                        entry.append(implementation)
                else:
                    entry.append(None)          # an object the code builds in a way not read: not known
                module.bindings.setdefault(_key(token), []).append(
                    implementation if isinstance(implementation, ClassV) else None)

    def _factory_classes(self, factory) -> list:
        """useFactory: () => cond ? new A() : new B(): the classes its return expressions construct (None for a
        return that is not `new SourceClass(..)` or such an instance).
        shortcut: returns read as written (ternary, await, parentheses), not through helper calls; follow them when needed."""
        if not isinstance(factory, FuncV) or factory.node is None:
            return [None]
        body = factory.node.child_by_field_name("body")
        returned, stack = [], [body] if body is not None else []
        if body is not None and body.type != "statement_block":
            returned, stack = [body], []
        while stack:
            node = stack.pop()
            if node.type == "return_statement":
                returned.extend(child for child in node.named_children if child.type != "comment")
            elif node.type not in ("arrow_function", "function_expression", "function_declaration", "method_definition") \
                    or node is body:
                stack.extend(node.named_children)
        found = []
        while returned:
            node = returned.pop()
            if node.type in ("parenthesized_expression", "await_expression"):
                returned.extend(node.named_children)
            elif node.type == "ternary_expression":
                returned.extend(node.child_by_field_name(side) for side in ("consequence", "alternative")
                                if node.child_by_field_name(side) is not None)
            else:
                try:
                    value = self.ev.deref(self.ev.ev(node, Ctx(factory.file, factory.env, factory.this)))
                except Exception:
                    value = None
                found.append(value.cls if isinstance(value, InstV) and isinstance(value.cls, ClassV) else None)
        return found or [None]

    def _visible(self, module_key, token, seen, exported=False, conditional=False):
        if module_key in seen or module_key not in self.modules:
            return
        module = self.modules[module_key]
        if token in module.bindings and (not exported or token in module.exports):
            for candidate in module.bindings[token]:
                yield candidate, conditional
            return
        for dep, uncertain in module.imports:
            if not exported or token in module.exports or dep in module.exports:
                yield from self._visible(dep, token, seen | {module_key}, True, conditional or uncertain)

    def implementations(self, value, consumer):
        """Methods that answer `receiver.method()` through a provider; None when the receiver is not such a type."""
        if not isinstance(value, MemberV) or not isinstance(value.base, InstV) or not isinstance(value.base.cls, ClassV):
            return None
        if self._map is None:
            self._build()
        declared = value.base.cls
        candidates = self._map.get(_key(declared))
        conditional = False
        owner = consumer.cls or (consumer.this.cls if isinstance(consumer.this, InstV) else None)
        if candidates is not None and isinstance(owner, ClassV) and _key(owner) in self.owners:
            reachable = [item for scope in self.owners[_key(owner)]
                         for item in self._visible(scope, _key(declared), set())]
            candidates = list({_key(c): c for c, _ in reachable if isinstance(c, ClassV)}.values())
            conditional = any(uncertain or c is None for c, uncertain in reachable) or len(self.owners[_key(owner)]) > 1
        if candidates is None:
            abstract = declared.node.type == "abstract_class_declaration" or b"abstract " in \
                declared.file.src[declared.node.start_byte:declared.node.start_byte + 200]
            if not abstract:
                return None
            candidates = self._subclasses.get(_key(declared), [])
        if any(candidate is None for candidate in candidates):
            return [], False
        methods = []
        for cls in candidates:
            method = _method(cls, value.prop)
            if method is not None:
                methods.append(FuncV(method, cls.file, {}, InstV(cls, cls.node, typed=True), value.prop, cls))
        return methods, conditional


def _method(cls: ClassV, name: str):
    body = cls.node.child_by_field_name("body")
    for member in body.named_children if body is not None else []:
        if member.type == "method_definition" and text(member.child_by_field_name("name"), cls.file.src) == name \
                and member.child_by_field_name("body") is not None:
            return member
    return None
