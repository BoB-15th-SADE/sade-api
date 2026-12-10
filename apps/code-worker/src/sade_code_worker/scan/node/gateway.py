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

from sade_code_worker.scan.node.engine.node_eval import Const, Ctx, ExtV, ObjV
from sade_code_worker.scan.node.engine.node_index import line_of, string_value, text
from sade_code_worker.scan.routing.gateway_routes import Rewrite

KIND = "express-proxy"
HPM = {"createProxyMiddleware", "legacyCreateProxyMiddleware", "proxy", "default"}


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
