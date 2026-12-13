"""Link Passport's default authenticator to a statically registered passport-jwt extractor."""

from .express_auth import cookie_extractor
from .node_eval import ArrV, CallV, Const, ExtV, FuncV, ObjV
from .node_index import text


def _external(value, path, *, new=False):
    return (isinstance(value, CallV) and value.new == new and isinstance(value.callee, ExtV)
            and value.callee.module == "passport-jwt" and value.callee.path == path)


def reassigned_binding(ev, node, ctx, depth=0):
    """A cached initializer is insufficient proof once the referenced binding has been assigned."""
    if not ev.assigned or node is None or not hasattr(node, "type"):
        return False
    if depth >= 16:
        return True
    if node.type in {"identifier", "shorthand_property_identifier"}:
        binding = ev.ix.lookup(ctx.file, node, text(node, ctx.file.src))
        if binding is None or binding.kind not in {"var", "decl"}:
            return False
        activation = ev.activation(ctx, binding.node, binding.file)
        if (binding.file.rel, binding.node.id, activation) in ev.assigned:
            return True
        return binding.kind == "var" and reassigned_binding(ev, binding.node.child_by_field_name("value"), ctx, depth + 1)
    field = {"member_expression": "object", "subscript_expression": "object", "call_expression": "function",
             "new_expression": "constructor"}.get(node.type)
    if field:
        return reassigned_binding(ev, node.child_by_field_name(field), ctx, depth + 1)
    if node.type in {"array", "parenthesized_expression", "spread_element"}:
        return any(reassigned_binding(ev, child, ctx, depth + 1) for child in node.named_children)
    return False


def _extractors(ev, value, *, allow_list=True):
    if isinstance(value, FuncV) and any(child.type == "async" for child in value.node.children):
        return None
    cookie = cookie_extractor(value)
    if cookie:
        return [cookie]
    if isinstance(value, CallV) and isinstance(value.callee, ExtV) and (
            value.callee.package in ev.modified_jwt_extractors or reassigned_binding(ev, value.node, value.ctx)):
        return None
    if _external(value, ("ExtractJwt", "fromAuthHeaderAsBearerToken")) and not value.args:
        return [{"type": "http", "scheme": "bearer"}]
    if allow_list and _external(value, ("ExtractJwt", "fromExtractors")) and len(value.args) == 1:
        if reassigned_binding(ev, value.args[0], value.ctx):
            return None
        readers = ev.deref(ev.ev(value.args[0], value.ctx))
        if (isinstance(readers, ArrV) and readers.complete and not getattr(readers, "membership_mutated", False)
                and 0 < len(readers.items) <= 32):
            schemes = []
            for reader in readers.items:
                item = _extractors(ev, ev.deref(reader), allow_list=False)
                if not item:
                    return None
                if item[0] not in schemes:
                    schemes.extend(item)
            return schemes
    return None


def snapshot_extractor(ev, strategy):
    """Passport-jwt copies jwtFromRequest from its options when the constructor runs."""
    if reassigned_binding(ev, strategy.node.child_by_field_name("constructor"), strategy.ctx):
        return
    strategy.jwt_extractor = None
    if len(strategy.args) == 2 and not reassigned_binding(ev, strategy.args[0], strategy.ctx):
        options = ev.deref(ev.ev(strategy.args[0], strategy.ctx))
        if (isinstance(options, ObjV) and options.complete and not options.spreads
                and not getattr(options, "uncertain_auth_options", False)):
            source = getattr(options, "jwt_extractor_assignment", (options.props.get("jwtFromRequest"), options.ctx))
            if not reassigned_binding(ev, *source):
                strategy.jwt_extractor = ev.deref(ev.obj_get(options, "jwtFromRequest"))


def _passport_receiver(ev, callee, call, ctx):
    function = call.child_by_field_name("function")
    if function.type not in {"member_expression", "subscript_expression"}:
        return False
    base = function.child_by_field_name("object")
    if reassigned_binding(ev, base, ctx):
        return False
    receiver = ev.deref(ev.ev(base, ctx))
    return (isinstance(receiver, ExtV) and receiver.module == "passport" and not receiver.path
            and receiver.package == callee.package)


def observe(ev, callee, node, args, ctx):
    """Keep only public transport details. An unknown name can overwrite any registration."""
    method = callee.path[0]
    explicit_name = len(args) >= 2 or method == "unuse"
    name = ev.deref(ev.ev(args[0], ctx)) if explicit_name and args and not reassigned_binding(ev, args[0], ctx) else None
    name = name.value if type(name) is Const and isinstance(name.value, str) and name.value else None
    strategy = ev.deref(ev.ev(args[-1], ctx)) if method == "use" and len(args) in {1, 2} else None
    extractor = None
    strategy_site = None
    if (_external(strategy, ("Strategy",), new=True) and hasattr(strategy, "jwt_extractor")
            and not reassigned_binding(ev, args[-1], ctx)):
        if not explicit_name and ev.sig(strategy) not in ev.modified_jwt_strategies:
            name = "jwt"
        # Only an unconditional, top-level installation establishes a strategy.
        parent = node.parent
        if (not ctx.conditions and parent.type == "expression_statement" and parent.parent.type == "program"
                and len(strategy.args) == 2 and _passport_receiver(ev, callee, node, ctx)):
            strategy_site = ev.sig(strategy)
            extractor = strategy.jwt_extractor

    registrations = ev.passport_registrations.setdefault(callee.package, {})
    sites = registrations.setdefault(name, {})
    sites[(ctx.file.rel, node.id)] = (strategy_site, extractor)


def _loads(ev, file, target):
    pending, seen = [file], set()
    while pending:
        current = pending.pop()
        if current == target:
            return True
        if current not in seen:
            seen.add(current)
            pending.extend(ev.module_loads.get(current, ()))
    return False


def strategy_policy(ev, call, ctx, callee, strategy, *, callback=False):
    """A Passport strategy array tries alternatives in order until one succeeds."""
    unknown = {"mode": "unknown"}
    registrations = ev.passport_registrations.get(callee.package, {})
    strategy = ev.deref(strategy)
    strategies = strategy.items if (isinstance(strategy, ArrV) and strategy.complete
                                    and not getattr(strategy, "membership_mutated", False)) else [strategy]
    if (not strategies or None in registrations or len(strategies) > 32 or reassigned_binding(ev, ev.args_of(call)[0], ctx)
            or not all(type(item) is Const and isinstance(item.value, str) for item in strategies)):
        return unknown
    schemes = []
    anonymous = False
    incomplete = False
    for item in strategies:
        name = item.value
        if name in registrations:
            sites = registrations[name]
            if len(sites) != 1 or not _passport_receiver(ev, callee, call, ctx):
                return unknown
            (rel, _), (strategy_site, extractor) = next(iter(sites.items()))
            if not strategy_site or strategy_site in ev.modified_jwt_strategies or not _loads(ev, ctx.file.rel, rel):
                return unknown
            choices = _extractors(ev, extractor)
            if not choices:
                if callback:
                    incomplete = True
                    continue
                return unknown
        elif name == "anonymous":
            anonymous = True
            continue
        elif name in {"jwt", "local"}:
            incomplete = True
            continue
        elif name in {"basic", "bearer"}:
            choices = [{"type": "http", "scheme": name}]
        else:
            return unknown
        for scheme in choices:
            if scheme not in schemes:
                schemes.append(scheme)
    if not schemes and anonymous and not incomplete:
        return {"mode": "anonymous"}
    result = {"mode": "optional" if anonymous else "required"}
    if anonymous:
        result["conditions"] = ["credential_branch_skipped"]
    if not incomplete and schemes:
        if len(schemes) == 1:
            result["scheme"] = schemes[0]
        else:
            result["schemes"] = schemes
    return result
