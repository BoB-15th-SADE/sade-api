"""NestJS dependency injection behind an abstract type (6-6): which class answers `this.repository.find()` when
`repository` is declared with an abstract class or a class other providers replace.

  providers: [{ provide: UserRepository, useClass: UsersRelationalRepository }]   -> UsersRelationalRepository
  providers: [{ provide: UserRepository, useExisting: OtherRepository }]          -> OtherRepository
  no provider entry, the declared class is abstract, and exactly one class in the scan extends it -> that class
  (like Spring choosing the one implementation of an interface).
useFactory / useValue and string tokens are not followed: the call stays CALL_TARGET_UNRESOLVED. Several candidate
classes (one per persistence driver, chosen by configuration) give CALL_TARGET_AMBIGUOUS: never a guess.
"""

from sade_code_worker.scan.node.engine.node_eval import ArrV, ClassV, Ctx, FuncV, InstV, MemberV, ObjV
from sade_code_worker.scan.node.engine.node_index import CLASS_TYPES, text
from sade_code_worker.scan.node.engine.node_schema import decorator_parts, decorators_of


def _key(cls: ClassV):
    return cls.file.rel, cls.node.start_byte


class Providers:
    def __init__(self, adapter):
        self.a, self.ev = adapter, adapter.ev
        self._map: dict | None = None
        self._subclasses: dict | None = None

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
                        self._module(args[0], f)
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

    def _module(self, node, f) -> None:
        try:
            metadata = self.ev.deref(self.ev.ev(node, Ctx(f, {})))
        except Exception:
            return
        if not isinstance(metadata, ObjV) or "providers" not in metadata.props:
            return
        providers = self.ev.deref(self.ev.obj_get(metadata, "providers"))
        for item in providers.items if isinstance(providers, ArrV) else []:
            item = self.ev.deref(item)
            if not isinstance(item, ObjV) or "provide" not in item.props:
                continue
            token = self.ev.deref(self.ev.obj_get(item, "provide"))
            if not isinstance(token, ClassV):
                continue
            implementation = None
            for key in ("useClass", "useExisting"):
                if key in item.props:
                    implementation = self.ev.deref(self.ev.obj_get(item, key))
            entry = self._map.setdefault(_key(token), [])
            if isinstance(implementation, ClassV):
                if all(_key(existing) != _key(implementation) for existing in entry if existing is not None):
                    entry.append(implementation)
            else:
                entry.append(None)              # useFactory / useValue: an object the code builds at runtime

    def implementations(self, value) -> list[FuncV] | None:
        """Methods that answer `receiver.method()` through a provider; None when the receiver is not such a type."""
        if not isinstance(value, MemberV) or not isinstance(value.base, InstV) or not isinstance(value.base.cls, ClassV):
            return None
        if self._map is None:
            self._build()
        declared = value.base.cls
        candidates = self._map.get(_key(declared))
        if candidates is None:
            abstract = declared.node.type == "abstract_class_declaration" or b"abstract " in \
                declared.file.src[declared.node.start_byte:declared.node.start_byte + 200]
            if not abstract:
                return None
            candidates = self._subclasses.get(_key(declared), [])
        if any(candidate is None for candidate in candidates):
            return []
        methods = []
        for cls in candidates:
            method = _method(cls, value.prop)
            if method is not None:
                methods.append(FuncV(method, cls.file, {}, InstV(cls, cls.node, typed=True), value.prop, cls))
        return methods


def _method(cls: ClassV, name: str):
    body = cls.node.child_by_field_name("body")
    for member in body.named_children if body is not None else []:
        if member.type == "method_definition" and text(member.child_by_field_name("name"), cls.file.src) == name \
                and member.child_by_field_name("body") is not None:
            return member
    return None
