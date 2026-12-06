"""Spring Cloud Gateway routes declared in Java / Kotlin RouteLocatorBuilder code, read into plain declarations.

The gateway route map (routing/gateway_routes.py) turns each declaration into a rule; it reads no Java or Kotlin itself.
One declaration per `.route(...)`: {"line", "rid", "skip": reason} when the route cannot be written exactly, else
{"line", "rid", "uri", "paths", "methods", "hosts", "other", "filters"}.
"""

import re

METHODS = {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE'}
NO_PATH = 'route has no .path(...) predicate with fixed text'
NO_URI = 'route target (.uri) is not a fixed string'


def java_string(s):
    return re.sub(r'\\(.)', r'\1', s)


def java_calls(text):
    """.name(args) calls in Java/Kotlin code, with nested parentheses and string literals inside args."""
    out = []
    for m in re.finditer(r'\.(\w+)\s*\(', text):
        depth, i, quote = 1, m.end(), None
        while i < len(text) and depth:
            c = text[i]
            if quote:
                if c == '\\': i += 1
                elif c == quote: quote = None
            elif c in '"\'': quote = c
            elif c == '(': depth += 1
            elif c == ')': depth -= 1
            i += 1
        out.append((m.group(1), text[m.end():i - 1]))
    return out


def read_gateway_routes(rel, text):
    """Declarations in source order, read lazily: a route read before a parse failure is already handed over."""
    return kotlin_routes(text) if rel.endswith('.kt') else java_routes(text)


def java_routes(text):
    starts = [m.start() for m in re.finditer(r'\.route\s*\(', text)]
    for i, start in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else len(text)
        build = text.find('.build()', start, end)
        chunk = text[start:build if build > 0 else end]
        line = text.count('\n', 0, start) + 1
        rid = (re.match(r'\.route\s*\(\s*(?:id\s*=\s*)?"([^"]*)"', chunk) or [None, None])[1]
        strings = lambda call: [java_string(x) for x in re.findall(r'"((?:[^"\\]|\\.)*)"', call)]
        calls = lambda *names: [(n.lower(), a) for n, a in java_calls(chunk) if n in names]
        paths = [p for _, a in calls('path') for p in strings(a)]
        uris = [strings(a) for _, a in calls('uri')]
        if not paths:
            yield {'line': line, 'rid': rid, 'skip': NO_PATH}
            continue
        if not uris or len(uris[0]) != 1 or not re.fullmatch(r'\s*"(?:[^"\\]|\\.)*"\s*', calls('uri')[0][1]):
            yield {'line': line, 'rid': rid, 'skip': NO_URI}
            continue
        methods = [m for _, a in calls('method') for m in re.findall(r'HttpMethod\.([A-Z]+)', a)]
        methods += [x.upper() for _, a in calls('method') for x in strings(a)]
        hosts = [h for _, a in calls('host') for h in strings(a)]
        other = sorted({n for n, _ in calls('header', 'query', 'cookie', 'remoteAddr', 'weight')})
        filters = [(n, strings(a) or [x.strip() for x in a.split(',') if x.strip()])
                   for n, a in calls('stripPrefix', 'prefixPath', 'rewritePath', 'setPath', 'modifyRequestBody', 'modifyResponseBody')]
        yield {'line': line, 'rid': rid, 'uri': uris[0][0], 'paths': paths, 'methods': methods, 'hosts': hosts,
               'other': other, 'filters': filters}


def kotlin_routes(content):
    """Spring Cloud Gateway Kotlin route lambdas, from Kotlin call nodes."""
    from sade_code_worker.scan.spring_boot.kotlin_native import _PARSER, _repair, calls, child, text, walk

    source = _repair(content.encode('utf-8'))
    root = _PARSER.parse(source).root_node

    def values(call):
        return [text(arg, source) for arg in call.arguments]

    def strings(call):
        return [java_string(value[1:-1]) for value in values(call)
                if re.fullmatch(r'"(?:[^"\\]|\\.)*"', value)]

    for route_node in walk(root):
        if route_node.type != 'call_expression':
            continue
        lam = child(route_node, 'annotated_lambda')
        if lam is None:
            continue
        route_call = next(calls(route_node, source), None)
        if route_call and route_call.name != 'route':
            nested = next(iter(route_node.named_children), None)
            route_call = next(calls(nested, source), None) if nested and nested.type == 'call_expression' else None
        if route_call is None or route_call.name != 'route' or route_call.receiver is None:
            continue
        line = route_call.site_line
        rid = strings(route_call)[0] if strings(route_call) else None
        body = child(lam, 'lambda_literal')
        statements = [call for call in calls(body, source)] if body else []
        paths = [path for call in statements if call.name == 'path' for path in strings(call)]
        uris = [strings(call) for call in statements if call.name == 'uri']
        if not paths:
            yield {'line': line, 'rid': rid, 'skip': NO_PATH}
            continue
        if len(uris) != 1 or len(uris[0]) != 1:
            yield {'line': line, 'rid': rid, 'skip': NO_URI}
            continue
        methods = [value.rsplit('.', 1)[-1].upper() for call in statements if call.name == 'method'
                   for value in values(call) if value.rsplit('.', 1)[-1].upper() in METHODS]
        hosts = [host for call in statements if call.name == 'host' for host in strings(call)]
        other = sorted({call.name.lower() for call in statements
                        if call.name in {'header', 'query', 'cookie', 'remoteAddr', 'weight'}})
        filter_names = {'stripPrefix', 'prefixPath', 'rewritePath', 'setPath',
                        'modifyRequestBody', 'modifyResponseBody'}
        filters = [(call.name, strings(call) or values(call)) for call in statements if call.name in filter_names]
        yield {'line': line, 'rid': rid, 'uri': uris[0][0], 'paths': paths, 'methods': methods, 'hosts': hosts,
               'other': other, 'filters': filters}
