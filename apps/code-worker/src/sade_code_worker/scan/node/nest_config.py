"""@nestjs/config values for the evaluator: ConfigService.get('app.apiPrefix') / getOrThrow(…) (design 4-5).

  'ns.key'   registerAs('ns', () => ({ key: <expr> })) (or a factory whose return is an object literal): <expr> is
             evaluated, so process.env.X || 'api' is the deployment value of X or the code default
  'KEY'      no namespace: the environment variable KEY from the deployment (Compose, Dockerfile, a loaded .env)
  get('k', d) a literal second argument is the code default when nothing else gives the value
Anything else stays unknown (MAPPING_CONFIG_UNRESOLVED / PATH_PREFIX_UNRESOLVED where it decides a path).
"""

from sade_code_worker.scan.node.engine.node_eval import Const, Ctx, EnvDefault, EnvValue, ExtV
from sade_code_worker.scan.node.engine.node_index import FUNCTION_TYPES, string_value, text


class ConfigLookup:
    def __init__(self, adapter):
        self.a = adapter
        self.ev = adapter.ev
        self.namespaces: dict[str, list] = {}         # ns -> [(object literal node, file)]
        for rel in sorted(adapter.ix.files):
            f = adapter.ix.files[rel]
            if b"registerAs" not in f.src:
                continue
            stack = [f.root]
            while stack:
                node = stack.pop()
                stack.extend(node.named_children)
                if node.type != "call_expression" or text(node.child_by_field_name("function"), f.src) != "registerAs":
                    continue
                args = adapter.ev.args_of(node)
                name = string_value(args[0], f.src) if args else None
                body = _object(args[1]) if len(args) > 1 else None
                if name and body is not None:
                    self.namespaces.setdefault(name, []).append((body, f))

    def is_config_service(self, receiver, ctx) -> bool:
        """this.configService / configService = app.get(ConfigService) / a parameter typed ConfigService."""
        value = self.ev.deref(receiver) if receiver is not None else None
        cls = getattr(value, "cls", None)
        if isinstance(cls, ExtV) and cls.module == "@nestjs/config" and tuple(cls.path)[-1:] == ("ConfigService",):
            return True
        callee = getattr(value, "callee", None)
        args = getattr(value, "args", None) or []
        if callee is not None and args:
            node = args[0]
            while node.type in ("instantiation_expression", "as_expression", "parenthesized_expression") \
                    and node.named_children:          # app.get(ConfigService<AllConfigType>)
                node = node.named_children[0]
            try:
                first = self.ev.deref(self.ev.ev(node, value.ctx or Ctx(value.file, {})))
            except Exception:
                return False
            return isinstance(first, ExtV) and first.module == "@nestjs/config" and tuple(first.path)[-1:] == ("ConfigService",)
        return False

    def get(self, key: str, default_node, ctx, package: str | None):
        namespace, _, rest = key.partition(".")
        if rest and namespace in self.namespaces and len(self.namespaces[namespace]) == 1:
            body, f = self.namespaces[namespace][0]
            value = self._property(body, f, rest.split("."))
            if value is not None:
                return value
        elif not rest:
            found = (self.ev.env_values.get(package) or {}).get(key)
            if found is not None:
                return EnvValue(found[0], key, found[1])
        if default_node is not None:
            default = string_value(default_node, ctx.file.src)
            if default is not None:
                return EnvDefault(default, f"ConfigService.get('{key}')")
        return None

    def _property(self, body, f, names):
        node = body
        for name in names:
            found = None
            for pair in node.named_children:
                if pair.type == "pair":
                    key = pair.child_by_field_name("key")
                    if (string_value(key, f.src) or text(key, f.src)) == name:
                        found = pair.child_by_field_name("value")
            if found is None:
                return None
            node = found
            if node.type != "object" and name != names[-1]:
                return None
        try:
            value = self.ev.deref(self.ev.ev(node, Ctx(f, {})))
        except Exception:
            return None
        return value if isinstance(value, Const) else None


def _object(factory):
    """The object literal a registerAs factory returns."""
    if factory is None or factory.type not in FUNCTION_TYPES:
        return None
    body = factory.child_by_field_name("body")
    while body is not None and body.type == "parenthesized_expression":
        body = body.named_children[0] if body.named_children else None
    if body is not None and body.type == "object":
        return body
    if body is not None and body.type == "statement_block":
        returns = [child for child in body.named_children if child.type == "return_statement"]
        if len(returns) == 1 and returns[0].named_children:
            value = returns[0].named_children[0]
            while value.type == "parenthesized_expression" and value.named_children:
                value = value.named_children[0]
            return value if value.type == "object" else None
    return None
