"""Source evidence for local, static Next.js rewrite aliases."""

import re
from collections import Counter, defaultdict

from .node_eval import ArrV, BudgetExceeded, Const, Ctx, FuncV, ObjV
from .node_index import line_of


def _local_path(value):
    if type(value) is Const and isinstance(value.value, str):
        path = value.value
        if re.fullmatch(r"/(?:[A-Za-z0-9_~-]+(?:/[A-Za-z0-9_~-]+)*/?)?", path):
            return path.rstrip("/") or "/"
    return None


def _literal_rules(adapter, config):
    function = adapter.next_config_value(config, "rewrites")
    if not isinstance(function, FuncV) or function.node.type not in {"method_definition", "arrow_function", "function_expression"}:
        return None
    body = function.node.child_by_field_name("body")
    if body is None:
        return None
    if body.type == "statement_block":
        statements = [child for child in body.named_children if child.type != "comment"]
        if len(statements) != 1 or statements[0].type != "return_statement":
            return None
        values = [child for child in statements[0].named_children if child.type != "comment"]
        if len(values) != 1:
            return None
        body = values[0]
    adapter.ev.begin_unit()
    try:
        rules = adapter.ev.deref(adapter.ev.ev(body, Ctx(function.file, function.env)))
    except (BudgetExceeded, RecursionError):
        return None
    return rules.items if isinstance(rules, ArrV) and rules.complete else None


def attach_next_rewrites(adapter, package, operations, base_path):
    config_source = adapter.next_config_src(package)
    if config_source is None:
        return
    rel, _, source = config_source
    config = adapter.next_config_object(rel, source)
    if config is None or "rewrites" not in config.props:
        return
    if "basePath" in config.props and type(adapter.next_config_value(config, "basePath")) is not Const:
        return
    rules = _literal_rules(adapter, config)
    if not rules:
        return

    sources = Counter()
    aliases = defaultdict(list)
    registered = {operation["path"] for operation in operations}
    prefix = base_path["value"].rstrip("/") if base_path else ""
    for rule in rules:
        if not isinstance(rule, ObjV) or rule.node is None or not rule.complete or rule.spreads:
            continue
        alias = _local_path(adapter.next_config_value(rule, "source"))
        if alias is None:
            continue
        public_path = adapter.root / package / "public" / alias.lstrip("/")
        alias = (prefix + alias).rstrip("/") or "/"
        sources[alias.lower()] += 1
        if set(rule.props) != {"source", "destination"} or alias in registered or public_path.is_file():
            continue
        destination = _local_path(adapter.next_config_value(rule, "destination"))
        if destination is not None:
            destination = (prefix + destination).rstrip("/") or "/"
            if destination in registered:
                aliases[destination].append({"path": alias, "file": rule.file.rel, "line": line_of(rule.node)})

    for operation in operations:
        linked = [alias for alias in aliases.get(operation["path"], ()) if sources[alias["path"].lower()] == 1]
        if linked:
            operation["next_route"]["aliases"] = sorted(linked, key=lambda alias: alias["path"])
