"""Which NestJS controllers an application registers: the module graph from NestFactory.create(AppModule).

The counterpart of Spring's component-scan scope (6-4): a controller is an API of the application only when a module
reached through `imports` from the root module lists it in `controllers`.
  - imports: SomeModule, forwardRef(() => SomeModule)                   -> reached
  - imports: X.forRoot(...), X.forRootAsync(...), X.register(...)       -> reached, conditional (dynamic module)
  - imports: cond ? [A] : [], ...(env ? [A] : []), a call we cannot read -> conditional / unresolved
A controller no application reaches is CONTROLLER_NOT_IN_APPLICATION; when an application's module graph has a part
that cannot be read, controllers it does not reach are APPLICATION_SCAN_UNRESOLVED (like Spring), never guessed in.
"""

from dataclasses import dataclass, field

from sade_code_worker.scan.node.engine.node_eval import ArrV, ClassV, Ctx, ExtV, NestAppV, ObjV
from sade_code_worker.scan.node.engine.node_index import CLASS_TYPES, line_of, text
from sade_code_worker.scan.node.engine.node_schema import decorator_parts, decorators_of

DYNAMIC_METHODS = {"forRoot", "forRootAsync", "register", "registerAsync", "forFeature", "forFeatureAsync"}


@dataclass
class Application:
    root_file: str
    root_line: int
    module: str | None                       # root module class name
    controllers: dict[tuple[str, str], list[str]] = field(default_factory=dict)  # (file, class) -> conditions
    complete: bool = True
    problems: list[str] = field(default_factory=list)
    instance: NestAppV | None = None
    module_files: set[str] = field(default_factory=set)


class ModuleGraph:
    def __init__(self, adapter):
        self.a = adapter
        self.ix = adapter.ix
        self.ev = adapter.ev

    def _val(self, node, f):
        return self.ev.deref(self.ev.ev(node, Ctx(f, {})))

    def applications(self) -> list[Application]:
        result = []
        started_packages = {self.ix.package_of(app.site) for app in self.ev.started_nest_apps}
        for instance in self.ev.nest_apps:
            rel, line = instance.ctx.file.rel, line_of(instance.node)
            if self.ix.package_of(instance.site) in started_packages and instance not in self.ev.started_nest_apps:
                continue
            app = Application(rel, line, None, instance=instance)
            if isinstance(instance.module, ClassV):
                app.module = instance.module.name
                self.ev.begin_unit()
                self._walk(instance.module, list(instance.ctx.conditions), app, set())
            else:
                app.complete = False
                app.problems.append(f"{rel}:{line}: root module of NestFactory.create is not statically known")
            result.append(app)
        return result

    def _module_object(self, cls: ClassV):
        for decorator in decorators_of(cls.node):
            name, args = decorator_parts(decorator, cls.file.src)
            if name == "Module":
                return (self._val(args[0], cls.file) if args else None), (args[0] if args else None)
        return None, None

    def _walk(self, cls: ClassV, conditions: list[str], app: Application, seen: set) -> None:
        key = (cls.file.rel, cls.node.start_byte, tuple(conditions))
        if key in seen or len(seen) > 2000:
            return
        seen.add(key)
        app.module_files.add(cls.file.rel)
        obj, node = self._module_object(cls)
        if obj is None:
            if node is not None:
                app.complete = False
                app.problems.append(f"{cls.file.rel}:{line_of(cls.node)}: @Module metadata of {cls.name} is not static")
            return
        self._metadata(obj, node, cls.file, conditions, app, seen, cls.name)

    def _metadata(self, obj, node, f, conditions, app, seen, owner) -> None:
        if not isinstance(obj, ObjV):
            app.complete = False
            app.problems.append(f"{f.rel}:{line_of(node) if node is not None else '?'}: module metadata of {owner} is not static")
            return
        raw = obj.props.get("controllers")
        items = self._written(raw, obj.file, conditions) if hasattr(raw, "type") else \
            [(item, obj.file, conditions) for item in self._items(obj, "controllers")]
        for item, item_file, item_conditions in items:
            value = self.ev.deref(item) if not hasattr(item, "type") else self._val(item, item_file)
            if isinstance(value, ClassV):
                app.controllers.setdefault((value.file.rel, value.name), list(item_conditions))
                if not item_conditions:
                    app.controllers[(value.file.rel, value.name)] = []
            else:
                app.complete = False
                app.problems.append(f"{obj.file.rel}: a controller of {owner} is not statically known")
        imports = obj.props.get("imports")
        if imports is None:
            return
        array = imports if hasattr(imports, "type") else None
        if array is not None and array.type == "array":
            for element in array.named_children:
                self._import(element, obj.file, conditions, app, seen, owner)
        else:
            value = self.ev.deref(self.ev.obj_get(obj, "imports"))
            if isinstance(value, ArrV) and value.complete:
                for item in value.items:
                    self._import_value(self.ev.deref(item), None, obj.file, conditions, app, seen, owner)
            else:
                app.complete = False
                app.problems.append(f"{obj.file.rel}: imports of {owner} are not statically known")

    def _items(self, obj: ObjV, name: str) -> list:
        if name not in obj.props:
            return []
        raw = obj.props[name]
        if hasattr(raw, "type") and raw.type == "array":
            return [child for child in raw.named_children if child.type != "comment"]
        value = self.ev.deref(self.ev.obj_get(obj, name))
        return list(value.items) if isinstance(value, ArrV) else []

    def _import(self, element, f, conditions, app, seen, owner) -> None:
        src = f.src
        if element.type == "comment":
            return
        if element.type in ("parenthesized_expression", "spread_element", "array"):
            for child in element.named_children:
                self._import(child, f, conditions, app, seen, owner)
            return
        if element.type == "ternary_expression":
            condition = text(element.child_by_field_name("condition"), src)[:160]
            for side in ("consequence", "alternative"):
                child = element.child_by_field_name(side)
                if child is not None:
                    self._import(child, f, [*conditions, f"{condition} ({side}) at {f.rel}:{line_of(element)}"],
                                 app, seen, owner)
            return
        if element.type == "identifier" and (declared := self._declared(element, f)) is not None:
            # const features = [A, ...(flag ? [B] : [])]; imports: [...features]: read the array as written, so each
            # module keeps its own condition
            value, owner_file = declared
            key = ("declared", owner_file.rel, value.start_byte, tuple(conditions))
            if key not in seen:
                seen.add(key)
                self._import(value, owner_file, conditions, app, seen, owner)
            return
        if element.type == "binary_expression" and text(element.child_by_field_name("operator"), src) in ("&&", "||"):
            condition = text(element.child_by_field_name("left"), src)[:160]
            right = element.child_by_field_name("right")
            if right is not None:
                self._import(right, f, [*conditions, f"{condition} at {f.rel}:{line_of(element)}"], app, seen, owner)
            return
        if element.type == "call_expression":
            fn = element.child_by_field_name("function")
            name = text(fn, src) if fn is not None else ""
            if name == "forwardRef":
                args = self.ev.args_of(element)
                body = args[0].child_by_field_name("body") if args else None
                if body is not None:
                    self._import(body, f, conditions, app, seen, owner)
                return
            if fn is not None and fn.type == "member_expression":
                method = text(fn.child_by_field_name("property"), src)
                target = self._val(fn.child_by_field_name("object"), f)
                if isinstance(target, ClassV) and method in DYNAMIC_METHODS:
                    condition = f"dynamic module {name}() at {f.rel}:{line_of(element)}"
                    self._walk(target, [*conditions, condition], app, seen)
                    result = self._val(element, f)
                    if isinstance(result, ObjV):
                        self._metadata(result, element, f, [*conditions, condition], app, seen, target.name)
                    return
                if not isinstance(target, ClassV) and target is not None and type(target).__name__ == "ExtV":
                    return                       # a library's module (TypeOrmModule.forRoot ...): no controllers here
        value = self._val(element, f)
        self._import_value(value, element, f, conditions, app, seen, owner)

    def _written(self, element, f, conditions, depth=0):
        """[(element, file, conditions)] of a controllers array as written: [...list] of a const array (here or
        imported by name), cond ? [A] : [B], flag && [A], nested arrays."""
        if depth > 8 or element.type == "comment":
            return []
        src = f.src
        if element.type in ("array", "spread_element", "parenthesized_expression"):
            return [found for child in element.named_children for found in self._written(child, f, conditions, depth + 1)]
        if element.type == "ternary_expression":
            condition = text(element.child_by_field_name("condition"), src)[:160]
            return [found for side in ("consequence", "alternative") if element.child_by_field_name(side) is not None
                    for found in self._written(element.child_by_field_name(side), f,
                                               [*conditions, f"{condition} ({side}) at {f.rel}:{line_of(element)}"], depth + 1)]
        if element.type == "binary_expression" and text(element.child_by_field_name("operator"), src) in ("&&", "||"):
            condition = text(element.child_by_field_name("left"), src)[:160]
            return self._written(element.child_by_field_name("right"), f,
                                 [*conditions, f"{condition} at {f.rel}:{line_of(element)}"], depth + 1)
        if element.type == "identifier" and (declared := self._declared(element, f)) is not None:
            return self._written(declared[0], declared[1], conditions, depth + 1)
        return [(element, f, conditions)]

    def _declared(self, element, f):
        """(array or conditional expression, file) a const / let named by `element` holds, in this file or imported by
        name from a scanned file; None for anything else (a class, a parameter, a call)."""
        b = self.ix.lookup(f, element, text(element, f.src))
        if b is not None and b.kind == "import" and b.imported not in ("default", "*", "cjs", ""):
            rel = self.ix.resolve_module(f.rel, b.spec)
            b = self.ix.top_decl(self.ix.files[rel], b.imported) if rel in self.ix.files else None
        if b is None or b.kind != "var" or b.path:
            return None
        value = b.node.child_by_field_name("value")
        while value is not None and value.type in ("as_expression", "satisfies_expression"):   # [..] as const
            value = value.named_children[0] if value.named_children else None
        if value is None or value.type not in ("array", "ternary_expression", "parenthesized_expression"):
            return None
        return value, b.file

    def _import_value(self, value, element, f, conditions, app, seen, owner) -> None:
        if isinstance(value, ClassV):
            self._walk(value, conditions, app, seen)
        elif isinstance(value, ArrV) and value.complete:
            for item in value.items:
                self._import_value(self.ev.deref(item), element, f, conditions, app, seen, owner)
        elif isinstance(value, ObjV) and ("module" in value.props or "controllers" in value.props):
            module = self.ev.deref(self.ev.obj_get(value, "module")) if "module" in value.props else None
            condition = f"dynamic module at {f.rel}:{line_of(element) if element is not None else '?'}"
            if isinstance(module, ClassV):
                self._walk(module, [*conditions, condition], app, seen)
            self._metadata(value, element, f, [*conditions, condition], app, seen, owner)
        elif type(value).__name__ == "ExtV":
            return                               # imported from a package: a library module
        else:
            app.complete = False
            where = f"{f.rel}:{line_of(element)}" if element is not None else f.rel
            app.problems.append(f"{where}: an import of {owner} is not statically known")


def controller_classes(adapter) -> set[tuple[str, str]]:
    """Classes decorated by the Controller imported from @nestjs/common."""
    found = set()
    for rel in sorted(adapter.ix.files):
        f = adapter.ix.files[rel]
        if b"@" not in f.src:
            continue
        stack = [f.root]
        while stack:
            node = stack.pop()
            stack.extend(node.named_children)
            if node.type not in CLASS_TYPES or (name := node.child_by_field_name("name")) is None:
                continue
            for decorator in decorators_of(node):
                expr = next(iter(decorator.named_children), None)
                if expr is None or expr.type != "call_expression":
                    continue
                callee = expr.child_by_field_name("function")
                if callee is None or callee.type not in ("identifier", "member_expression"):
                    continue
                adapter.ev.begin_unit()
                binding = adapter.ev.deref(adapter.ev.ev(callee, Ctx(f, {})))
                if isinstance(binding, ExtV) and binding.module == "@nestjs/common" and binding.path == ("Controller",):
                    found.add((rel, text(name, f.src)))
                    break
    return found
