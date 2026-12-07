"""A project's own Pydantic alias_generator (fastapi.md F-REQ-08: it names every field without an explicit alias),
read without running the project's code: a small interpreter for what such a function is made of, the field name
and literals through str methods, indexing and slicing, `+`, join, comprehensions, conditions, unpacking and calls of
other such functions (pydantic.alias_generators' too). Anything else (a global, a setting, I/O, a library call) is
not static: the caller keeps its unresolved reading.

The same interpreter reads a dependency factory (fastapi.md F-REQ-12 E-12): Depends(make_dep(strict=False)) is the
callable make_dep returns for those arguments (Factory)."""

from sade_code_worker.scan.ir.sanitize import safe_text
from sade_code_worker.scan.python.source import Module, arguments, parameters, string_value

STR_METHODS = {"split", "rsplit", "capitalize", "lower", "upper", "title", "strip", "lstrip", "rstrip", "replace",
               "join", "startswith", "endswith", "isupper", "islower", "isdigit", "isalpha", "isalnum",
               "removeprefix", "removesuffix", "swapcase", "casefold", "partition", "rpartition", "count", "find",
               "zfill", "center", "ljust", "rjust", "splitlines"}
BUILTINS = {"len": len, "str": str, "list": list, "tuple": tuple, "reversed": lambda value: list(reversed(value)),
            "enumerate": lambda value: list(enumerate(value)), "bool": bool, "int": int}
MAX_STEPS = 5000                                     # interpreter steps per generator call
MAX_DEPTH = 4                                        # project functions called from the generator
MAX_SIZE = 4096                                      # longest string / list / width a step may make
FAILURES = (RecursionError, ValueError, TypeError, IndexError, KeyError, AttributeError, MemoryError, OverflowError)


class NotStatic(Exception):
    pass


def _reason(error: Exception) -> str:
    """What the caller says: project source is quoted, so it goes through the common sanitizer."""
    return safe_text(str(error)) if isinstance(error, NotStatic) else f"{type(error).__name__} when read"


def _sized(value):
    if isinstance(value, (str, list)) and len(value) > MAX_SIZE or isinstance(value, int) and abs(value) > MAX_SIZE ** 3:
        raise NotStatic("it makes a value too large")
    return value


class Generator:
    """generate(name) -> the alias, or None when the function is not static (said once by reason)."""

    def __init__(self, values, module: Module, node, library: dict):
        self.values, self.module, self.node, self.library = values, module, node, library
        self.reason: str | None = None
        self.steps = 0

    def __call__(self, name: str) -> str | None:
        self.steps = 0
        try:
            result = self._apply(self.module, self.node, [name], 0)
        except (NotStatic, *FAILURES) as error:
            self.reason = _reason(error)
            return None
        if not isinstance(result, str):
            self.reason = "it does not give a string"
            return None
        return result

    # ---------- functions ----------

    def _apply(self, module: Module, node, args: list, depth: int):
        if depth > MAX_DEPTH:
            raise NotStatic("it calls functions too deep")
        if node.type == "lambda":
            names = [item for item in self._names(module, node.child_by_field_name("parameters"))]
            return self._expr(module, node.child_by_field_name("body"), dict(zip(names, args)), depth)
        if node.type != "function_definition":
            raise NotStatic(f"{module.text(node)[:40]} is not a function of the project")
        names = [name for name, _, _ in parameters(module, node)]
        if len(names) < len(args):
            raise NotStatic("its parameters do not match")
        scope = dict(zip(names, args))
        result = self._block(module, node.child_by_field_name("body"), scope, depth)
        if result is _NONE:
            raise NotStatic("it returns nothing")
        return result

    @staticmethod
    def _names(module: Module, node) -> list[str]:
        return [module.text(item) for item in (node.named_children if node is not None else [])
                if item.type == "identifier"]

    def _block(self, module: Module, block, scope: dict, depth: int):
        for statement in block.named_children if block is not None else []:
            self._step()
            kind = statement.type
            if kind == "comment" or kind == "pass_statement":
                continue
            if kind == "function_definition" and self._define(module, statement, scope):
                continue
            if kind == "expression_statement":
                inner = statement.named_children[0] if statement.named_children else None
                if inner is not None and inner.type == "assignment":
                    self._assign(module, inner, scope, depth)
                elif inner is not None and inner.type == "string":
                    continue                               # a docstring
                else:
                    raise NotStatic(f"statement {module.text(statement)[:40]} is not static")
            elif kind == "return_statement":
                value = statement.named_children[0] if statement.named_children else None
                return self._expr(module, value, scope, depth) if value is not None else None
            elif kind == "if_statement":
                branches = [(statement.child_by_field_name("condition"), statement.child_by_field_name("consequence"))]
                otherwise = None
                for clause in statement.children:
                    if clause.type == "elif_clause":
                        branches.append((clause.child_by_field_name("condition"),
                                         clause.child_by_field_name("consequence")))
                    elif clause.type == "else_clause":
                        otherwise = clause.child_by_field_name("body")
                chosen = next((body for condition, body in branches if self._expr(module, condition, scope, depth)),
                              otherwise)
                if chosen is not None:
                    result = self._block(module, chosen, scope, depth)
                    if result is not _NONE:
                        return result
            else:
                raise NotStatic(f"statement {module.text(statement)[:40]} is not static")
        return _NONE

    def _assign(self, module: Module, node, scope: dict, depth: int) -> None:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if right is None:
            return                                         # an annotation alone
        value = self._expr(module, right, scope, depth)
        if left.type == "identifier":
            scope[module.text(left)] = value
            return
        if left.type in ("pattern_list", "tuple_pattern", "list_pattern"):
            items = list(left.named_children)
            starred = [index for index, item in enumerate(items) if item.type == "list_splat_pattern"]
            value = list(value)
            if len(starred) > 1 or not starred and len(items) != len(value):
                raise NotStatic("an unpacking does not match")
            if starred:
                at = starred[0]
                after = len(items) - at - 1
                if len(value) < len(items) - 1:
                    raise NotStatic("an unpacking does not match")
                parts = value[:at] + [value[at:len(value) - after]] + value[len(value) - after:]
            else:
                parts = value
            for item, part in zip(items, parts):
                target = item.named_children[0] if item.type == "list_splat_pattern" and item.named_children else item
                if target.type != "identifier":
                    raise NotStatic("an unpacking target is not a name")
                scope[module.text(target)] = part
            return
        raise NotStatic(f"assignment to {module.text(left)[:40]} is not static")

    # ---------- expressions ----------

    def _step(self) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise NotStatic("it takes too many steps")

    def _expr(self, module: Module, node, scope: dict, depth: int):
        return _sized(self._value(module, node, scope, depth))

    def _value(self, module: Module, node, scope: dict, depth: int):
        self._step()
        kind = node.type
        if kind in ("parenthesized_expression", "expression_statement") and node.named_children:
            return self._expr(module, node.named_children[0], scope, depth)
        if kind == "identifier":
            name = module.text(node)
            if name in scope:
                return scope[name]
            return self._name(module, node)
        if kind in ("string", "concatenated_string"):
            return self._string(module, node, scope, depth)
        if kind == "integer":
            return int(module.text(node), 0)
        if kind in ("true", "false", "none"):
            return {"true": True, "false": False, "none": None}[kind]
        if kind in ("list", "tuple"):
            return [self._expr(module, item, scope, depth) for item in node.named_children]
        if kind == "binary_operator":
            left = self._expr(module, node.child_by_field_name("left"), scope, depth)
            right = self._expr(module, node.child_by_field_name("right"), scope, depth)
            operator = module.text(node.child_by_field_name("operator"))
            if operator == "+" and type(left) is type(right) and isinstance(left, (str, int, list)):
                return left + right
            if operator == "*" and isinstance(left, str) and isinstance(right, int) and 0 <= right <= 64:
                return left * right
            if operator in ("-", "%", "//") and isinstance(left, int) and isinstance(right, int) and right:
                return {"-": left - right, "%": left % right, "//": left // right}[operator]
            raise NotStatic(f"operator {operator} is not read")
        if kind == "unary_operator" and module.text(node.child_by_field_name("operator")) == "-":
            return -self._expr(module, node.child_by_field_name("argument"), scope, depth)
        if kind == "not_operator":
            return not self._expr(module, node.child_by_field_name("argument"), scope, depth)
        if kind == "boolean_operator":
            left = self._expr(module, node.child_by_field_name("left"), scope, depth)
            operator = module.text(node.child_by_field_name("operator"))
            if (operator == "and") != bool(left):
                return left
            return self._expr(module, node.child_by_field_name("right"), scope, depth)
        if kind == "comparison_operator":
            return self._compare(module, node, scope, depth)
        if kind == "conditional_expression":
            body, condition, otherwise = node.named_children[:3]
            return self._expr(module, body if self._expr(module, condition, scope, depth) else otherwise, scope, depth)
        if kind == "subscript":
            value = self._expr(module, node.child_by_field_name("value"), scope, depth)
            index = node.child_by_field_name("subscript")
            if not isinstance(value, (str, list)):
                raise NotStatic("a subscript of a value that is not a string or list")
            if index.type == "slice":
                parts, current = [], None
                for child in index.children:
                    if child.type == ":":
                        parts.append(current)
                        current = None
                    else:
                        current = self._expr(module, child, scope, depth)
                parts.append(current)
                return value[slice(*(parts + [None] * (3 - len(parts)))[:3])]
            return value[self._expr(module, index, scope, depth)]
        if kind in ("list_comprehension", "generator_expression"):
            return self._comprehension(module, node, scope, depth)
        if kind == "call":
            return self._call(module, node, scope, depth)
        raise NotStatic(f"{module.text(node)[:40]} is not static")

    def _name(self, module: Module, node):
        raise NotStatic(f"it reads {module.text(node)}, which is not the field name or a literal")

    def _define(self, module: Module, node, scope: dict) -> bool:
        return False

    def _string(self, module: Module, node, scope: dict, depth: int) -> str:
        text = string_value(module, node)
        if text is not None:
            if "\\" in text:
                raise NotStatic("a string with an escape is not read")
            return text
        if node.type != "string":
            raise NotStatic("a string is not static")
        out = []
        for child in node.children:                       # f"{head}{rest}"
            if child.type == "string_content":
                if any(mark in module.text(child) for mark in ("\\", "{", "}")):
                    raise NotStatic("a string with an escape is not read")
                out.append(module.text(child))
            elif child.type not in ("string_start", "string_end", "interpolation"):
                raise NotStatic("a string with an escape is not read")
            elif child.type == "interpolation":
                expression = child.named_children[0] if child.named_children else None
                if expression is None or len(child.named_children) > 1:
                    raise NotStatic("a formatted value is not read")
                value = self._expr(module, expression, scope, depth)
                if not isinstance(value, (str, int)):
                    raise NotStatic("a formatted value is not a string")
                out.append(str(value))
        return "".join(out)

    def _compare(self, module: Module, node, scope: dict, depth: int) -> bool:
        operands = [child for child in node.children if child.is_named]
        operators = [module.text(child) for child in node.children if not child.is_named]
        values = [self._expr(module, item, scope, depth) for item in operands]
        ops = {"==": lambda a, b: a == b, "!=": lambda a, b: a != b, "in": lambda a, b: a in b,
               "not in": lambda a, b: a not in b, "<": lambda a, b: a < b, ">": lambda a, b: a > b,
               "<=": lambda a, b: a <= b, ">=": lambda a, b: a >= b, "is": lambda a, b: a is b,
               "is not": lambda a, b: a is not b}
        joined = " ".join(operators).replace("not in", "not_in").replace("is not", "is_not").split()
        for position, operator in enumerate(joined):
            operator = operator.replace("not_in", "not in").replace("is_not", "is not")
            if operator not in ops:
                raise NotStatic(f"comparison {operator} is not read")
            if not ops[operator](values[position], values[position + 1]):
                return False
        return True

    def _comprehension(self, module: Module, node, scope: dict, depth: int) -> list:
        body = node.child_by_field_name("body") or node.named_children[0]
        clauses = [child for child in node.named_children if child.type in ("for_in_clause", "if_clause")]
        out: list = []

        def run(position: int, local: dict) -> None:
            if position == len(clauses):
                out.append(self._expr(module, body, local, depth))
                return
            clause = clauses[position]
            if clause.type == "if_clause":
                if self._expr(module, clause.named_children[0], local, depth):
                    run(position + 1, local)
                return
            target, source = clause.child_by_field_name("left"), clause.child_by_field_name("right")
            items = self._expr(module, source, local, depth)
            if not isinstance(items, (str, list)):
                raise NotStatic("a loop over a value that is not a string or list")
            names = [target] if target.type == "identifier" else list(target.named_children)
            for item in items:
                self._step()
                inner = dict(local)
                values = [item] if len(names) == 1 else list(item)
                if len(values) != len(names) or any(name.type != "identifier" for name in names):
                    raise NotStatic("a loop target is not read")
                inner.update({module.text(name): value for name, value in zip(names, values)})
                run(position + 1, inner)

        run(0, dict(scope))
        return out

    def _call(self, module: Module, node, scope: dict, depth: int):
        function = node.child_by_field_name("function")
        positional, keywords = arguments(node)
        listed = node.child_by_field_name("arguments")
        if listed is not None and listed.type == "generator_expression":     # "".join(w for w in rest)
            positional, keywords, listed = [listed], {}, None
        if listed is not None and any(item.type in ("list_splat", "dictionary_splat") for item in listed.named_children):
            raise NotStatic("a call with unpacked arguments is not read")
        verb = module.text(function.child_by_field_name("attribute")) if function.type == "attribute" else None
        if keywords and not (verb in ("split", "rsplit") and set(keywords) <= {"sep", "maxsplit"}):
            raise NotStatic("a call with keyword arguments is not read")
        if verb in STR_METHODS and not (function.child_by_field_name("object").type == "identifier" and
                                        module.text(function.child_by_field_name("object")) not in scope):
            value = self._expr(module, function.child_by_field_name("object"), scope, depth)
            if not isinstance(value, str):
                raise NotStatic(f".{verb}() of a value that is not a string")
            args = [self._expr(module, item, scope, depth) for item in positional]
            named = {key: self._expr(module, item, scope, depth) for key, item in keywords.items()}
            if verb == "join" and not (isinstance(args[0], list) and all(isinstance(item, str) for item in args[0])):
                raise NotStatic("join of values that are not strings")
            if any(isinstance(item, int) and item > MAX_SIZE for item in args) or \
                    verb == "replace" and len(args) > 1 and len(value) * len(str(args[1])) > MAX_SIZE * MAX_SIZE:
                raise NotStatic("it makes a value too large")          # "x".ljust(10**20) before it is made
            return getattr(value, verb)(*args, **named)
        if function.type == "identifier" and module.text(function) in BUILTINS and \
                self.values.resolve(module, function) is None and module.text(function) not in scope:
            return BUILTINS[module.text(function)](*[self._expr(module, item, scope, depth) for item in positional])
        external = self.values.external(module, function) if function.type in ("identifier", "attribute") else None
        if external and external.rsplit(".", 1)[-1] in self.library and external.startswith("pydantic"):
            args = [self._expr(module, item, scope, depth) for item in positional]
            if len(args) != 1 or not isinstance(args[0], str):
                raise NotStatic(f"{external} is called with other arguments")
            return self.library[external.rsplit(".", 1)[-1]](args[0])
        found = self.values.resolve(module, function) if function.type in ("identifier", "attribute") else None
        if found and found[0] == "function":
            args = [self._expr(module, item, scope, depth) for item in positional]
            return self._apply(found[1], found[2], args, depth + 1)
        raise NotStatic(f"it calls {module.text(function)[:40]}, which is not read")


_NONE = object()                                      # a block that ran to its end without return


def project_generator(values, module: Module, node, library: dict) -> Generator | None:
    """The Generator of alias_generator=<node> when it names a project function or is a lambda, else None."""
    if node is None:
        return None
    if node.type == "lambda":
        return Generator(values, module, node, library)
    found = values.resolve(module, node) if node.type in ("identifier", "attribute") else None
    if found and found[0] == "function":
        return Generator(values, found[1], found[2], library)
    return None



class Ref:
    """A callable of the project a factory gives: ("function" | "class", module, node), called: an object of the class
    (FastAPI calls its __call__)."""

    def __init__(self, kind: str, module: Module, node, called: bool = False):
        self.kind, self.module, self.node, self.called = kind, module, node, called


class Factory(Generator):
    """make_dep(args) of Depends(make_dep(args)): the Ref it returns when the arguments are static values (literals,
    module constants, project functions and classes) and the return is decided by them; else None (E-12)."""

    def __init__(self, values):
        super().__init__(values, None, None, {})

    def result(self, module: Module, call, owner: Module, function) -> Ref | None:
        self.steps, self.reason = 0, None
        try:
            positional, keywords = arguments(call)
            listed = call.child_by_field_name("arguments")
            if listed is None or listed.type != "argument_list" or any(
                    item.type in ("list_splat", "dictionary_splat") for item in listed.named_children):
                raise NotStatic("its arguments are not static")
            scope = self._bind(module, positional, keywords, owner, function)
            found = self._block(owner, function.child_by_field_name("body"), scope, 0)
        except (NotStatic, *FAILURES) as error:
            self.reason = _reason(error)
            return None
        return found if isinstance(found, Ref) else None

    def _bind(self, module: Module, positional: list, keywords: dict, owner: Module, function) -> dict:
        """The arguments of the call by Python's rules: positional ones up to *args / the bare *, *args takes the
        rest, keyword-only ones by name; **kwargs and an argument with no parameter are not static."""
        scope, position, keyword_only, keywords = {}, 0, False, dict(keywords)
        listed = function.child_by_field_name("parameters")
        for item in listed.named_children if listed is not None else []:
            inner = item.named_children[0] if item.type == "typed_parameter" and item.named_children else item
            if inner.type == "list_splat_pattern":         # *roles: the positional arguments left
                name = inner.named_children[0] if inner.named_children else None
                if name is not None:
                    scope[owner.text(name)] = [self._expr(module, given, {}, 0) for given in positional[position:]]
                position, keyword_only = len(positional), True
                continue
            if inner.type == "keyword_separator":
                keyword_only = True
                continue
            if inner.type in ("positional_separator", "dictionary_splat_pattern"):
                continue
            name_node = item.child_by_field_name("name") if item.type in (
                "default_parameter", "typed_default_parameter") else inner
            if name_node is None or name_node.type != "identifier":
                raise NotStatic("a parameter is not read")
            name = owner.text(name_node)
            default = item.child_by_field_name("value")
            if name in keywords:
                scope[name] = self._expr(module, keywords.pop(name), {}, 0)
            elif not keyword_only and position < len(positional):
                scope[name] = self._expr(module, positional[position], {}, 0)
                position += 1
            elif default is not None:
                scope[name] = self._expr(owner, default, {}, 0)
            else:
                raise NotStatic(f"parameter {name} has no value")
        if keywords or position < len(positional):
            raise NotStatic("an argument has no parameter")
        return scope

    def _name(self, module: Module, node):
        found = self.values.resolve(module, node)
        if found and found[0] in ("function", "class"):
            return Ref(found[0], found[1], found[2])
        if found and found[0] == "assign" and found[2].type in ("string", "integer", "true", "false", "none"):
            return self._expr(found[1], found[2], {}, 0)           # a module constant
        raise NotStatic(f"it reads {module.text(node)}, which is not a static value")

    def _define(self, module: Module, node, scope: dict) -> bool:
        if node.type != "function_definition":
            return False
        scope[module.text(node.child_by_field_name("name"))] = Ref("function", module, node)
        return True

    def _call(self, module: Module, node, scope: dict, depth: int):
        function = node.child_by_field_name("function")
        found = self.values.resolve(module, function) if function.type in ("identifier", "attribute") else None
        if found and found[0] == "class":                  # return Checker(role): FastAPI calls the object
            return Ref("class", found[1], found[2], called=True)
        return super()._call(module, node, scope, depth)
