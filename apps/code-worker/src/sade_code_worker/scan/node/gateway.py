"""Express as a gateway (BFF): http-proxy-middleware and express-http-proxy mounts as routing IR rules (6-10).

  app.use('/api/orders', createProxyMiddleware({ target: 'http://orders:8080', pathRewrite: { '^/old': '/new' } }))
  app.use(createProxyMiddleware('/api', { target }))              (http-proxy-middleware 2: a path filter argument)
  app.use(createProxyMiddleware({ pathFilter: '/api', target }))  (http-proxy-middleware 3)
  app.use('/billing', proxy('http://billing:8080'))                (express-http-proxy)
What the forwarded path is depends on the library: http-proxy-middleware 3 and express-http-proxy forward the path
below the mount (`/api/orders/7` -> `/7`), http-proxy-middleware 2 forwards the whole path. The major version comes
from package.json `dependencies`; a range that does not name it, a pathRewrite function, a router function or a
target that is not static is not guessed: the rule is skipped with the reason (GATEWAY_RULE_SKIPPED).
"""

import re
from urllib.parse import urlsplit

from sade_code_worker.node_sources import launch_targets
from sade_code_worker.scan.node.engine.node_eval import Const, Ctx, ExtV, FuncV, ObjV
from sade_code_worker.scan.node.engine.node_index import line_of, string_value, text
from sade_code_worker.scan.routing.gateway_routes import Rewrite

KIND = "express-proxy"
HPM = {"createProxyMiddleware", "legacyCreateProxyMiddleware", "proxy", "default"}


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


def listener_facts(adapter):
    """Selected entry and actual straight-line source calls, without a control-flow/callback execution model."""
    facts = []
    for router, values, file, node, conditions, entry, calls in adapter.ev.listen_sites:
        if router.key in adapter.ev.modified_listen_apps or conditions or not values or len(values) > 3:
            continue
        if not _straight_startup(adapter, file, node, entry, calls):
            continue
        package = adapter.ix.package_of(router.site or router.file.rel)
        entries = {rel for rel in adapter.ev.startup_entries if adapter.ix.package_of(rel) == package}
        profile, source = adapter.ev.env_values.get(package, {}).get('NODE_ENV', (None, {}))
        manifest = adapter.ix.packages.get(package) or {}
        script = (manifest.get('scripts') or {}).get(profile)
        if source.get('origin') == 'scan_request' and isinstance(script, str):
            entries = {resolved for target in launch_targets({'scripts': {'start': script}})
                       if (resolved := adapter.ix.source_entry(package, target))}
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
        fact = {'service': adapter.service_of(router.site or router.file.rel), 'port': port, 'bind': bind,
                'source': {'file': file.rel, 'line': line_of(node)}}
        if fact not in facts:
            facts.append(fact)
    return facts


def _major(manifest: dict, package: str) -> int | None:
    value = (manifest.get("dependencies") or {}).get(package)
    match = re.match(r"^\s*[\^~>=v]*\s*(\d+)", str(value or ""))
    return int(match.group(1)) if match else None


def proxy_rules(adapter, services: dict, packages: list) -> tuple[list[dict], list[dict]]:
    """(route rules, skipped) in the gateway reader's route-map shape."""
    rules, skipped = [], []
    manifests = {package.directory: package.manifest for package in packages}
    roots = sorted(services, key=len, reverse=True)
    for rel in sorted(adapter.ix.files):
        f = adapter.ix.files[rel]
        if b"http-proxy-middleware" not in f.src and b"express-http-proxy" not in f.src:
            continue
        owner = next((root for root in roots if root == "." or rel.startswith(root + "/")), None)
        if owner is None:
            continue
        gateway = services[owner].name
        manifest = next((manifests[d] for d in sorted(manifests, key=len, reverse=True)
                         if d == "." or rel.startswith(d + "/")), {})
        stack = [f.root]
        while stack:
            node = stack.pop()
            stack.extend(node.named_children)
            if node.type != "call_expression":
                continue
            fn = node.child_by_field_name("function")
            if fn is None or fn.type != "member_expression" or text(fn.child_by_field_name("property"), f.src) != "use":
                continue
            args = adapter.ev.args_of(node)
            mount = string_value(args[0], f.src) if args and args[0].type in ("string", "template_string") else None
            for arg in args[1:] if mount is not None else args:
                if arg.type != "call_expression":
                    continue
                callee = arg.child_by_field_name("function")
                try:
                    target = adapter.ev.deref(adapter.ev.ev(callee, Ctx(f, {})))
                except Exception:
                    continue
                if not isinstance(target, ExtV) or target.module not in ("http-proxy-middleware", "express-http-proxy"):
                    continue
                where = {"file": rel, "line": line_of(node)}
                rule, reason = _rule(adapter, f, arg, target, mount, manifest, gateway, where)
                if rule:
                    rules.append(rule)
                else:
                    skipped.append({"kind": KIND, "file": rel, "line": where["line"], "reason": reason,
                                    "text": "proxy registration (see source location)"})
    return rules, skipped


def _const(adapter, value):
    value = adapter.ev.deref(value) if value is not None else None
    return value.value if isinstance(value, Const) and isinstance(value.value, (str, int)) else None


def _rule(adapter, f, call, target, mount, manifest, gateway, where):
    ev, ctx = adapter.ev, Ctx(f, {})
    args = ev.args_of(call)
    values = [ev.deref(ev.ev(arg, ctx)) for arg in args]
    rewrite = Rewrite()
    if target.module == "express-http-proxy":
        address = _const(adapter, values[0]) if values else None
        options = values[1] if len(values) > 1 else None
        if isinstance(options, ObjV) and any(key in options.props for key in ("proxyReqPathResolver", "filter")):
            return None, "express-http-proxy rewrites or filters the path in a function"
        strips = True
        path_filter = None
        rewrite_map = None
    else:
        options = values[-1] if values else None
        path_filter = _const(adapter, values[0]) if len(values) > 1 else None
        if not isinstance(options, ObjV):
            return None, "proxy options are not static"
        address = _const(adapter, ev.obj_get(options, "target")) if "target" in options.props else None
        if "router" in options.props:
            return None, "http-proxy-middleware chooses the target in a router function"
        if "pathFilter" in options.props:
            path_filter = _const(adapter, ev.obj_get(options, "pathFilter"))
            if path_filter is None:
                return None, "pathFilter is not a fixed path"
        rewrite_map = ev.deref(ev.obj_get(options, "pathRewrite")) if "pathRewrite" in options.props else None
        major = _major(manifest, "http-proxy-middleware")
        if major is None:
            return None, "the http-proxy-middleware major version (forwarded path below the mount or whole) is not known"
        strips = major >= 3 and mount is not None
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
    prefix = (mount or path_filter or "/").rstrip("/") or "/"
    if path_filter and mount and not path_filter.startswith("/"):
        return None, "path filter is not a path"
    matcher = {"prefix": "/"} if prefix == "/" else {"segment_prefix": prefix}
    if strips and mount and mount != "/":
        rewrite.old, rewrite.new = mount.rstrip("/"), ""
    if rewrite_map is not None:
        if not isinstance(rewrite_map, ObjV) or len(rewrite_map.props) != 1:
            return None, "pathRewrite is a function or has several patterns"
        key = next(iter(rewrite_map.props))
        replacement = _const(adapter, ev.obj_get(rewrite_map, key))
        if replacement is None or not re.fullmatch(r"\^(/[A-Za-z0-9._~/-]*)", key):
            return None, f"pathRewrite {key!r} is not '^<fixed path>'"
        literal = key[1:]
        current = rewrite.old
        rewrite.old = (current + literal) if strips and current else literal
        rewrite.new = replacement.rstrip("/") if replacement not in ("", "/") else ""
    if base and base not in ("", "/"):
        rewrite.prefix(base)
    if rewrite.problem:
        return None, rewrite.problem
    rule = {"from_service": gateway[:100], "match": matcher, "target_service": host, "target_endpoint": endpoint,
            "payload_passthrough": True, "evidence": [{"file": where["file"], "line": where["line"], "kind": KIND}]}
    out = rewrite.emit()
    if out:
        rule["rewrite"] = out
    return rule, None
