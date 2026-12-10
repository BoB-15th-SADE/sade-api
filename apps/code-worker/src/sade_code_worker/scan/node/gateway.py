"""Actual Express app.use proxy declarations, with bounded factory/options and startup proofs.

EHP 1/2 drops the mount and ignores the target URL path. HPM 2 keeps the original mounted path;
HPM 3 drops the mount, and both prepend a static target base. Only createProxyMiddleware with
one static options object is supported; dynamic filters, hooks and ambiguous versions are skipped.
"""

import re
from urllib.parse import urlsplit

from sade_code_worker.node_sources import launch_targets
from sade_code_worker.scan.node.engine.node_eval import Const, ExtV, FuncV, ObjV
from sade_code_worker.scan.node.engine.passport_strategies import reassigned_binding
from sade_code_worker.scan.node.engine.node_index import line_of, string_value, text
from sade_code_worker.scan.routing.gateway_routes import Rewrite

KIND = "express-proxy"
PROXY_MODULES = {"http-proxy-middleware", "express-http-proxy"}


def _straight_statement(node, block, file, *, error_subscription=False):
    if error_subscription and node.parent is not None and node.parent.type == 'member_expression':
        member = node.parent
        call = member.parent
        if (member.child_by_field_name('object') == node and text(member.child_by_field_name('property'), file.src) == 'on'
                and call is not None and call.type == 'call_expression'
                and call.child_by_field_name('function') == member):
            arguments = call.child_by_field_name('arguments')
            args = arguments.named_children if arguments is not None else []
            if len(args) == 2 and string_value(args[0], file.src) == 'error' and args[1].type in {
                    'arrow_function', 'function_expression', 'function'}:
                node = call
    if node.parent is not None and node.parent.type == 'await_expression':
        node = node.parent
    statement = node.parent
    return bool(statement is not None and statement.type == 'expression_statement' and statement.parent == block
                and not any(s.start_byte < statement.start_byte and s.type in {
                    'if_statement', 'switch_statement', 'try_statement', 'while_statement', 'do_statement',
                    'for_statement', 'for_in_statement', 'return_statement', 'throw_statement'}
                    for s in block.named_children))


def _straight_startup(adapter, file, node, entry, calls):
    if entry not in adapter.ix.files or len(calls) > 3:
        return False
    current = adapter.ix.files[entry]
    block = current.root
    for call, caller, function, source, conditions, stable in calls:
        callee = call.child_by_field_name('function') if call is not None and call.type == 'call_expression' else None
        if (caller is None or caller.rel != current.rel or conditions or callee is None or callee.type != 'identifier'
                or 'generator' in function.type or any(child.type == '*' for child in function.children)
                or not stable or not _straight_statement(call, block, caller)):
            return False
        block = function.child_by_field_name('body')
        if block is None or block.type != 'statement_block':
            return False
        current = source
    return file.rel == current.rel and _straight_statement(node, block, file, error_subscription=True)


def _selected_entries(adapter, router):
    package = adapter.ix.package_of(router.site or router.file.rel)
    entries = {rel for rel in adapter.ev.startup_entries if adapter.ix.package_of(rel) == package}
    profile, source = adapter.ev.env_values.get(package, {}).get('NODE_ENV', (None, {}))
    manifest = adapter.ix.packages.get(package) or {}
    script = (manifest.get('scripts') or {}).get(profile)
    if source.get('origin') == 'scan_request' and isinstance(script, str):
        entries = {resolved for target in launch_targets({'scripts': {'start': script}})
                   if (resolved := adapter.ix.source_entry(package, target))}
    return entries


def listener_facts(adapter):
    """Selected entry and actual straight-line source calls, without a control-flow/callback execution model."""
    facts = []
    for router, values, file, node, conditions, entry, calls in adapter.ev.listen_sites:
        if router.key in adapter.ev.modified_listen_apps or conditions or not values or len(values) > 3:
            continue
        if not _straight_startup(adapter, file, node, entry, calls):
            continue
        entries = _selected_entries(adapter, router)
        if len(entries) != 1 or entry not in entries:
            continue
        port = adapter.ev.deref(values[0])
        port = port.value if isinstance(port, Const) else None
        if type(port) is str and len(port) <= 5 and port.isascii() and port.isdigit():
            port = int(port)
        if type(port) is not int or not 1 <= port <= 65535:
            continue
        bind = None
        if len(values) > 1:
            host = adapter.ev.deref(values[1])
            if isinstance(host, Const) and isinstance(host.value, str):
                bind = host.value
            elif not isinstance(host, FuncV) or len(values) != 2:
                continue
        if len(values) == 3 and not isinstance(adapter.ev.deref(values[2]), FuncV):
            continue
        fact = {'service': adapter.service_of(router.site or router.file.rel), 'app': router.key, 'port': port, 'bind': bind,
                'source': {'file': file.rel, 'line': line_of(node)}}
        if fact not in facts:
            facts.append(fact)
    return facts


def _major(manifest: dict, package: str) -> int | None:
    value = (manifest.get("dependencies") or {}).get(package)
    match = re.match(r"^\s*[\^~>=v]*\s*(\d+)", str(value or ""))
    return int(match.group(1)) if match else None


def _proxy_major(manifest: dict, package: str) -> int | None:
    value = (manifest.get("dependencies") or {}).get(package)
    match = re.fullmatch(r"\s*[\^~v]?([123])(?:\.(?:\d+|[xX*])){0,2}\s*", str(value or ""))
    return int(match.group(1)) if match else None


def _native_method_blocks(adapter, event):
    """Methods a supported native middleware may finish; None means its effect is unknown."""
    args = adapter.ev.args_of(event['node'])
    if len(args) != 1 or args[0].type != 'call_expression':
        return None
    callee = args[0].child_by_field_name('function')
    if reassigned_binding(adapter.ev, callee, event['ctx']):
        return None
    target = adapter.ev.deref(adapter.ev.ev(callee, event['ctx']))
    if not isinstance(target, ExtV) or (target.module, target.package) in adapter.ev.modified_gateway_modules:
        return None
    options = adapter.ev.args_of(args[0])
    if target.module == 'cors' and target.path in ((), ('default',)) and not options:
        return frozenset({'OPTIONS'})
    if target.module != 'express':
        return None
    if target.path == ('static',) and len(options) == 1:
        root = adapter.ev.deref(adapter.ev.ev(options[0], event['ctx']))
        if isinstance(root, Const) and isinstance(root.value, str) and root.value:
            return frozenset({'GET', 'HEAD'})
        return None
    if target.path not in {('json',), ('urlencoded',), ('raw',), ('text',)}:
        return None
    if not options:
        return frozenset()
    allowed = {'limit'} if target.path == ('json',) else {'limit', 'extended'} if target.path == ('urlencoded',) else set()
    if len(options) != 1 or options[0].type != 'object' or not allowed:
        return None
    value = adapter.ev.deref(adapter.ev.ev(options[0], event['ctx']))
    if not isinstance(value, ObjV) or not value.complete or value.spreads or set(value.props) - allowed:
        return None
    for key, node in value.props.items():
        if node.type not in {'string', 'number', 'true', 'false'}:
            return None
        item = adapter.ev.deref(adapter.ev.obj_get(value, key))
        if not isinstance(item, Const) or (key == 'extended' and type(item.value) is not bool
                or key == 'limit' and type(item.value) not in (str, int)):
            return None
    return frozenset()


def _preceding_route_overlap(adapter, paths, rule):
    prefix = (rule.get('match') or {}).get('segment_prefix') or '/'
    for value in paths:
        value = adapter.ev.deref(value)
        path = value.value if isinstance(value, Const) else None
        if not isinstance(path, str) or not re.fullmatch(r'/[A-Za-z0-9._~/-]*', path):
            return True
        path, comparison_prefix = path.casefold(), prefix.casefold()
        if comparison_prefix == '/' or path == comparison_prefix or path.startswith(comparison_prefix + '/'):
            return True
    return False


def proxy_rules(adapter, services: dict, packages: list) -> tuple[list[dict], list[dict]]:
    """Only actual Express app.use events; unsupported registration proof stays conditional."""
    rules, skipped = [], []
    bound = adapter.ev.listening_apps | adapter.ev.entry_exports
    for router in list(adapter.ev.routers.values()):
        if router.framework != 'express' or router.kind != 'app' or router.key not in bound:
            continue
        gateway = adapter.service_of(router.site or router.file.rel)
        if gateway not in {settings.name for settings in services.values()}:
            continue
        manifest = adapter.ix.packages.get(adapter.ix.package_of(router.site or router.file.rel)) or {}
        opaque = False
        blocked_methods = set()
        preceding_routes = []
        for order, event in enumerate(router.events):
            if event['kind'] != 'use':
                if event['kind'] == 'route':
                    preceding_routes.extend(event['paths'])
                continue
            node, f, ctx = event['node'], event['file'], event['ctx']
            args = adapter.ev.args_of(node)
            mount = string_value(args[0], f.src) if args and args[0].type == 'string' else None
            handlers = args[1:] if mount is not None else args
            accepted = False
            for arg in handlers:
                if arg.type != 'call_expression':
                    continue
                callee = arg.child_by_field_name('function')
                target = adapter.ev.deref(adapter.ev.ev(callee, ctx))
                if not isinstance(target, ExtV) or target.module not in PROXY_MODULES:
                    continue
                where = {'file': f.rel, 'line': line_of(node)}
                if len(handlers) != 1 or mount is not None and not re.fullmatch(r'/[A-Za-z0-9._~/-]*', mount):
                    rule, reason = None, 'proxy mount or handler chain is not a supported fixed registration'
                elif (target.module, target.package) in adapter.ev.modified_gateway_modules or router.key in adapter.ev.modified_use_apps or reassigned_binding(adapter.ev, callee, ctx) or reassigned_binding(
                        adapter.ev, node.child_by_field_name('function').child_by_field_name('object'), ctx):
                    rule, reason = None, 'proxy registration bindings or app.use may have changed'
                else:
                    rule, reason = _rule(adapter, f, arg, target, mount, manifest, gateway, where, ctx)
                if rule:
                    entry, calls = event.get('startup_entry'), event.get('startup_calls', ())
                    entries = _selected_entries(adapter, router)
                    conditions = []
                    if (event['conditions'] or len(entries) != 1 or entry not in entries
                            or not _straight_startup(adapter, f, node, entry, calls)):
                        conditions.append('proxy_registration_unverified')
                    if opaque:
                        conditions.append('preceding_middleware_unmodelled')
                    if _preceding_route_overlap(adapter, preceding_routes, rule):
                        conditions.append('preceding_route_overlap')
                    if conditions:
                        rule['conditions'] = conditions
                    if blocked_methods:
                        rule['blocked_methods'] = sorted(blocked_methods)
                    rule['registration_order'] = order
                    rules.append(rule)
                    accepted = True
                else:
                    skipped.append({'kind': KIND, **where, 'reason': reason,
                                    'text': 'proxy registration (see source location)'})
            if not accepted:
                blocks = _native_method_blocks(adapter, event)
                if blocks is None:
                    opaque = True
                else:
                    blocked_methods.update(blocks)
    return rules, skipped


def _const(adapter, value):
    value = adapter.ev.deref(value) if value is not None else None
    return value.value if isinstance(value, Const) and isinstance(value.value, (str, int)) else None


def _rule(adapter, f, call, target, mount, manifest, gateway, where, ctx):
    ev = adapter.ev
    args = ev.args_of(call)
    values = [ev.deref(ev.ev(arg, ctx)) for arg in args]
    rewrite = Rewrite()
    major = _proxy_major(manifest, target.module)
    if target.module == "express-http-proxy":
        if target.path not in ((), ('default',)) or major not in (1, 2) or not 1 <= len(values) <= 2:
            return None, "proxy factory or major version is not supported"
        address = _const(adapter, values[0]) if values else None
        options = values[1] if len(values) > 1 else None
        if options is not None and (not isinstance(options, ObjV) or not options.complete or options.spreads
                                   or set(options.props) - {'https'}):
            return None, "proxy options are not a supported static declaration"
        strips, rewrite_map = True, None
    else:
        if target.path != ('createProxyMiddleware',) or major not in (2, 3) or len(values) != 1:
            return None, "proxy factory or major version is not supported"
        options = values[0]
        if (not isinstance(options, ObjV) or not options.complete or options.spreads
                or set(options.props) - {'target', 'pathRewrite'}):
            return None, "proxy options are not a supported static declaration"
        address = _const(adapter, ev.obj_get(options, "target")) if "target" in options.props else None
        rewrite_map = ev.deref(ev.obj_get(options, "pathRewrite")) if "pathRewrite" in options.props else None
        strips = major == 3 and mount is not None
    if address is None:
        return None, "proxy target is not static"
    address = str(address)
    if "$" in address:
        return None, "proxy target contains an unresolved variable"
    try:
        parsed = urlsplit(address if "://" in address else "http://" + address)
        host, port, base = parsed.hostname, parsed.port, parsed.path
        if (parsed.scheme not in ("http", "https") or not host or any(c.isspace() for c in address)
                or port is not None and not 1 <= port <= 65535):
            return None, "proxy target is not a supported HTTP(S) address"
    except ValueError:
        return None, "proxy target is not a valid HTTP(S) address"
    scheme = parsed.scheme
    if target.module == "express-http-proxy" and scheme != "https" and len(values) > 1:
        if not isinstance(options, ObjV) or not options.complete or options.spreads:
            return None, "proxy HTTPS option is not static"
        if "https" in options.props:
            secure = ev.deref(ev.obj_get(options, "https"))
            if not isinstance(secure, Const) or type(secure.value) is not bool:
                return None, "proxy HTTPS option is not a static boolean"
            if secure.value:
                scheme = "https"
    # An omitted port and the scheme's explicit default identify the same transport endpoint.
    endpoint = {"scheme": scheme, "host": host, "port": port if port is not None else
                443 if scheme == "https" else 80}
    prefix = (mount or "/").rstrip("/") or "/"
    matcher = {"prefix": "/"} if prefix == "/" else {"segment_prefix": prefix}
    if strips and mount and mount != "/":
        rewrite.old, rewrite.new = mount.rstrip("/"), ""
    if rewrite_map is not None:
        if (not isinstance(rewrite_map, ObjV) or not rewrite_map.complete or rewrite_map.spreads
                or len(rewrite_map.props) != 1):
            return None, "pathRewrite is a function or has several patterns"
        key = next(iter(rewrite_map.props))
        replacement = _const(adapter, ev.obj_get(rewrite_map, key))
        if (not isinstance(replacement, str) or replacement != '' and not re.fullmatch(r'/[A-Za-z0-9._~/-]*', replacement)
                or not re.fullmatch(r"\^(/[A-Za-z0-9._~/-]*)", key)):
            return None, "pathRewrite is not a supported fixed prefix replacement"
        literal = key[1:]
        current = rewrite.old
        rewrite.old = (current + literal) if strips and current else literal
        rewrite.new = replacement
    if target.module == "http-proxy-middleware" and base and base not in ("", "/"):
        rewrite.prefix(base)
    if rewrite.problem:
        return None, rewrite.problem
    rule = {"from_service": gateway[:100], "match": matcher, "target_service": host, "target_endpoint": endpoint,
            "payload_passthrough": True, "evidence": [{"file": where["file"], "line": where["line"], "kind": KIND}]}
    out = rewrite.emit()
    if out:
        rule["rewrite"] = out
    return rule, None
