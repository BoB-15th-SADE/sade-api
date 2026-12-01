"""Caddy v2 configuration (Caddyfile and Caddy JSON) -> gateway rules in the shape of the nginx rules.

Caddy runs the directives of a site in a fixed order (redir, rewrite, uri, basic_auth, forward_auth, handle, respond,
reverse_proxy, file_server ...), not in the order written; directives of the same name with one path matcher run
longest path first; sibling handle / handle_path blocks are exclusive. The Caddyfile is first turned into the route
list Caddy itself would run (the same structure as Caddy JSON: routes of matcher sets and handlers, subroutes for
handle / handle_path / route), and both formats are then walked by one evaluator:

  every terminal handler (reverse_proxy, respond, abort, error, file_server ...) becomes a leaf with the original paths
  that reach it, the rewrites before it, the matchers on the way (remote_ip, host, method ...) and the middlewares
  (basic_auth, forward_auth) in front of it.

A reverse_proxy leaf is written like an nginx location with proxy_pass: earlier leaves that take part of its paths are
"shadowed" entries (respond 403/404 = blocked, another proxy = overridden, anything else = answered by the gateway),
an earlier leaf that takes all of them unconditionally gives "local_response", remote_ip matchers become allow / deny
access controls with the remoteaddr condition, basic_auth and forward_auth become the auth_basic / auth_request
controls nginx gives. A guard or middleware on a narrower path splits it off as its own rule, as an nginx location
for that path would be. Paths Caddy matches by suffix, inner wildcard or regular expression, placeholders the scan
cannot fill and upstreams that are not a fixed address are listed in "skipped", not guessed.
"""
import copy
import fnmatch
import functools
import json
import re

from .gateway_routes import METHODS, Rewrite, entry_of_host, host_of, upstream_of

KIND = 'caddy'
MAX_DEPTH = 10

# Caddy's default directive order (caddyserver.com/docs/caddyfile/directives); handle_path sorts as handle
ORDER = ['tracing', 'map', 'vars', 'fs', 'root', 'log_append', 'log_skip', 'log_name', 'log_level', 'header',
         'copy_response_headers', 'request_body', 'timeouts', 'redir', 'method', 'rewrite', 'uri', 'try_files',
         'basic_auth', 'forward_auth', 'request_header', 'encode', 'push', 'intercept', 'templates', 'invoke', 'handle',
         'route', 'abort', 'error', 'copy_response', 'respond', 'metrics', 'reverse_proxy', 'php_fastcgi', 'file_server',
         'acme_server']
ALIASES = {'basicauth': 'basic_auth', 'handle_path': 'handle'}
# directives that change nothing about where a request goes or who may send it
BENIGN = {'tracing', 'map', 'vars', 'fs', 'root', 'log_append', 'log_skip', 'log_name', 'log_level', 'header',
          'copy_response_headers', 'request_body', 'timeouts', 'method', 'request_header', 'encode', 'push', 'intercept',
          'templates', 'copy_response', 'tls', 'log', 'skip_log', 'bind', 'handle_errors', 'import_once'}
BENIGN_HANDLERS = {'headers', 'encode', 'vars', 'templates', 'request_body', 'map', 'tracing', 'push', 'log_append',
                   'intercept', 'copy_response', 'copy_response_headers', 'log_skip', 'log_name'}
# a lone path argument is the destination or body of these, not a matcher
SINGLE_ARG_NOT_MATCHER = {'rewrite', 'respond', 'redir', 'error', 'uri', 'try_files', 'root', 'invoke', 'import'}
REMOTE = ('remote_ip', 'client_ip')
REWRITES = {'rewrite', 'uri', 'try_files'}       # a rewrite of only some requests: kept as a control
ENV = re.compile(r'\{\$([A-Za-z_][A-Za-z0-9_]*)(?::([^{}]*))?\}|\{env\.([A-Za-z_][A-Za-z0-9_]*)\}')


# ---------- tokens and blocks ----------

def caddy_tokens(text):
    """Caddyfile text -> [(value, line, logical line, quoted)]: whitespace-separated words, "quoted" and `raw` tokens
    (a quoted { or } is an argument, not a block), <<HEREDOCs, # comments (at a word start) and a backslash at the
    end of a line continuing it."""
    tokens, i, n, line, logical = [], 0, len(text), 1, 0
    while i < n:
        c = text[i]
        if c == '\n':
            line, logical, i = line + 1, logical + 1, i + 1
        elif c == '\\' and text[i + 1:i + 2] == '\n':
            line, i = line + 1, i + 2
        elif c == '\\' and text[i + 1:i + 3] == '\r\n':
            line, i = line + 1, i + 3
        elif c.isspace():
            i += 1
        elif c == '#':
            while i < n and text[i] != '\n': i += 1
        elif c == '"':
            j, out, start = i + 1, [], line
            while j < n and text[j] != '"':
                if text[j] == '\\' and j + 1 < n and text[j + 1] == '"':
                    j += 1
                elif text[j] == '\n':
                    line += 1
                out.append(text[j])
                j += 1
            if j >= n: raise ValueError(f'unterminated quote on line {start}')
            tokens.append((''.join(out), start, logical, True))
            i = j + 1
        elif c == '`':
            j = text.find('`', i + 1)
            if j < 0: raise ValueError(f'unterminated backtick on line {line}')
            tokens.append((text[i + 1:j], line, logical, True))
            line += text.count('\n', i, j)
            i = j + 1
        elif text.startswith('<<', i) and re.match(r'<<[A-Za-z0-9_]+[ \t]*\r?\n', text[i:]):
            m = re.match(r'<<([A-Za-z0-9_]+)[ \t]*\r?\n', text[i:])
            marker, start, j = m.group(1), line, i + m.end()
            line += 1
            body = []
            while j < n:
                end = text.find('\n', j)
                end = n if end < 0 else end
                row = text[j:end]
                stripped = row.lstrip()
                if stripped.rstrip() == marker or (stripped.startswith(marker) and stripped[len(marker):][:1].isspace()):
                    indent = row[:len(row) - len(stripped)]
                    tokens.append(('\n'.join(r[len(indent):] if r.startswith(indent) else r for r in body), start, logical, True))
                    i = j + len(indent) + len(marker)       # tokens after the closing marker are arguments too
                    break
                body.append(row.rstrip('\r'))
                line += 1
                j = end + 1
            else:
                raise ValueError(f'heredoc <<{marker} on line {start} is not closed')
        else:
            j = i
            while j < n and not text[j].isspace(): j += 1
            tokens.append((text[i:j], line, logical, False))
            i = j
    return tokens


def caddy_parse(text):
    """Caddyfile -> [{'name', 'args', 'line', 'block'}]: one entry per line of tokens, a { at its end opens its block
    (name '' for a block without a directive: the global options)."""
    tokens, pos = caddy_tokens(text), 0

    def block(depth):
        nonlocal pos
        out, current, current_line = [], [], None

        def flush():
            if current:
                out.append({'name': current[0][0], 'args': [t for t, _ in current[1:]], 'line': current[0][1], 'block': None})
                current.clear()
        while pos < len(tokens):
            value, line, logical, quoted = tokens[pos]
            if current and logical != current_line:
                flush()
            pos += 1
            if not quoted and value == '{':
                node = {'name': current[0][0] if current else '', 'args': [t for t, _ in current[1:]],
                        'line': current[0][1] if current else line, 'block': None}
                current.clear()
                node['block'] = block(depth + 1)
                out.append(node)
            elif not quoted and value == '}':
                flush()
                if depth == 0: raise ValueError(f'unexpected "}}" on line {line}')
                return out
            else:
                if not current: current_line = logical
                current.append((value, line))
        flush()
        if depth: raise ValueError('missing "}"')
        return out
    return block(0)


def _walk_nodes(nodes):
    for node in nodes:
        yield node
        if node.get('block'):
            yield from _walk_nodes(node['block'])


def _snippet_name(node):
    m = re.fullmatch(r'\(([^()\s]+)\)', node['name'] or '')
    return m.group(1) if m and node['block'] is not None and not node['args'] else None


def _route_name(node):
    m = re.fullmatch(r'&\(([^()\s]+)\)', node['name'] or '')
    return m.group(1) if m and node['block'] is not None else None


# ---------- path matchers and rewrites ----------

def _kv(m):
    return ('exact', m['exact']) if 'exact' in m else ('prefix', m['prefix'])


def meet(a, b):
    """The paths both matchers take (exact / prefix), or None."""
    (ka, va), (kb, vb) = _kv(a), _kv(b)
    if ka == 'exact' and kb == 'exact': return a if va == vb else None
    if ka == 'exact': return a if va.startswith(vb) else None
    if kb == 'exact': return b if vb.startswith(va) else None
    return a if va.startswith(vb) else b if vb.startswith(va) else None


def covers(a, b):
    """Does matcher a take every path b takes?"""
    (ka, va), (kb, vb) = _kv(a), _kv(b)
    return va == vb and kb == 'exact' if ka == 'exact' else vb.startswith(va)


def takes(m, path):
    k, v = _kv(m)
    return path == v if k == 'exact' else path.startswith(v)


def caddy_path(pattern):
    """A Caddy path matcher -> ({'exact'|'prefix': ...}, None) or (None, reason). /a exact, /a/* and /a* by prefix."""
    p = str(pattern)
    if re.search(r'\{\$|\{env\.', p): return None, f'path {p!r} is set by an environment variable'
    if '{' in p: return None, f'path {p!r} uses a placeholder'
    if p in ('*', '/*'): return {'prefix': '/'}, None
    if not p.startswith('/'): return None, f'path pattern {p!r} matches by suffix, not by a fixed path'
    body = p[:-1] if p.endswith('*') else p
    if '*' in body: return None, f'path pattern {p!r} has a wildcard inside it'
    return ({'prefix': body} if p.endswith('*') else {'exact': p}), None


class PathMap:
    """How a request path becomes the path sent on: the leading `old` replaced by `new`, or one fixed path."""

    def __init__(self):
        self.old, self.new, self.path, self.problem = '', '', None, None

    def copy(self):
        out = PathMap()
        out.__dict__.update(self.__dict__)
        return out

    def fail(self, reason):
        self.problem = self.problem or reason

    def forward(self, scope):
        """The scope's paths as seen after the rewrites so far."""
        if self.path is not None: return {'exact': self.path}
        kind, value = _kv(scope)
        return {kind: self.new + value[len(self.old):]}

    def back(self, pattern, scope):
        """A matcher written after the rewrites (it sees rewritten paths) -> the original paths within `scope` it takes."""
        if self.problem: return scope
        if self.path is not None: return scope if takes(pattern, self.path) else None
        both = meet(pattern, self.forward(scope))
        if both is None: return None
        kind, value = _kv(both)
        return {kind: self.old + value[len(self.new):]}

    def strip(self, prefix, scope):
        """uri strip_prefix / handle_path: drop `prefix` from the start of the path when it is there."""
        prefix = str(prefix).rstrip('/')
        if not prefix: return
        if not prefix.startswith('/') or '{' in prefix:
            return self.fail(f'strip_prefix {prefix!r} is not a fixed path')
        if self.path is not None:
            if self.path.startswith(prefix): self.path = self.path[len(prefix):] or '/'
            return
        _, current = _kv(self.forward(scope))
        if self.new.startswith(prefix):
            self.new = self.new[len(prefix):]
        elif prefix.startswith(self.new) and current.startswith(prefix):
            self.old, self.new = self.old + prefix[len(self.new):], ''
        elif prefix.startswith(current):
            self.fail(f'strip_prefix {prefix} applies to only part of the matched paths')

    def rewrite_to(self, to):
        """rewrite <to>: a fixed path, or a fixed path before {path} / {uri} (a prefix added)."""
        path = str(to).split('?', 1)[0]
        if path in ('{uri}', '{path}', '{http.request.uri}', '{http.request.uri.path}', ''):
            return
        m = re.fullmatch(r'(/[^{}]*)\{(?:path|uri|http\.request\.uri(?:\.path)?)\}', path)
        if m:
            if self.path is not None: self.path = m.group(1) + self.path
            else: self.new = m.group(1) + self.new
            return
        if path.startswith('/') and '{' not in path:
            self.path = path
            return
        self.fail(f'rewrite to {to!r} uses placeholders')

    def rewrite(self, scope):
        """-> the route-map Rewrite for rules taking `scope`."""
        out = Rewrite()
        if self.problem:
            out.fail(self.problem)
        elif self.path is not None:
            out.path = self.path
        elif 'exact' in scope:
            sent = self.forward(scope)['exact'] or '/'
            if sent != scope['exact']: out.path = sent
        elif self.old != self.new:
            out.old, out.new = self.old, self.new
        return out


# ---------- matcher sets (Caddyfile named matchers and JSON match objects) ----------

def _listed(value):
    return value if isinstance(value, list) else [] if value is None or value is True else [value]


def _ranges(value):
    if isinstance(value, dict): value = value.get('ranges')
    return [str(r) for r in _listed(value) if str(r) != 'forwarded']


def convert_set(s):
    """One matcher set -> {'paths': [(matcher | None, reason)] | None, 'hosts', 'methods', 'conds', 'excluded'}."""
    where = {'file': s.get('_file'), 'line': s.get('_line')}
    out = {'paths': None, 'hosts': None, 'methods': None, 'conds': [], 'excluded': []}
    for key, value in s.items():
        if key.startswith('_'): continue
        if key == 'path':
            out['paths'] = [caddy_path(p) for p in _listed(value)]
        elif key == 'path_regexp':
            out['paths'] = [(None, 'regular-expression path matcher')]
        elif key == 'host':
            out['hosts'] = [str(h).lower() for h in _listed(value)]
        elif key == 'method':
            out['methods'] = {str(m).upper() for m in _listed(value)}
        elif key in REMOTE:
            out['conds'].append({'type': 'remote_ip', 'ranges': _ranges(value), 'negated': False, **where})
        elif key == 'not':
            for sub in _listed(value):
                if not isinstance(sub, dict): continue
                keys = {k for k in sub if not k.startswith('_')}
                if keys == {'path'}:
                    for matcher, reason in (caddy_path(p) for p in _listed(sub['path'])):
                        if matcher: out['excluded'].append(matcher)
                        else: out['conds'].append({'type': 'path', 'negated': True, **where})
                elif keys and keys <= set(REMOTE):
                    out['conds'].append({'type': 'remote_ip', 'ranges': [r for k in keys for r in _ranges(sub[k])],
                                         'negated': True, **where})
                else:
                    for k in sorted(keys):
                        out['conds'].append({'type': 'remote_ip' if k in REMOTE else k, 'ranges': [], 'negated': True, **where})
        else:
            out['conds'].append({'type': key, 'negated': False, **where})
    return out


def condition_name(cond):
    return 'remoteaddr' if cond['type'] == 'remote_ip' else str(cond['type']).lower()


# ---------- Caddyfile -> Caddy routes ----------

class Caddyfile:
    """One entry Caddyfile with its imports, snippets and global options, adapted to Caddy routes per site."""

    def __init__(self, ex, rel, text):
        self.ex, self.rel = ex, rel
        self.unresolved = []          # (file, line, import argument)
        tree = self.top(caddy_parse(ex.caddy_env(text, rel)), rel, 0, (rel,))
        self.snippets = {_snippet_name(n): n['block'] for n in tree if _snippet_name(n)}
        self.named_routes = {_route_name(n): n['block'] for n in tree if _route_name(n)}
        tree = [n for n in tree if not _snippet_name(n) and not _route_name(n)]
        tree = self.expand(tree, 0)
        self.options = {}
        if tree and tree[0]['name'] == '' and tree[0]['block'] is not None:
            self.options = self.global_options(tree.pop(0)['block'])
        self.positions = self.order(self.options.get('order') or [])
        self.sites = []
        if tree and tree[0]['block'] is None and tree[0]['name'] not in ('', 'import'):
            first = tree[0]               # a file with one site may leave out its braces
            self.sites.append((self.addresses(first), tree[1:], first))
        else:
            for node in tree:
                if node['block'] is not None and node['name']:
                    self.sites.append((self.addresses(node), node['block'], node))

    # imports
    def files(self, arg, owner):
        return self.ex.caddy_include(arg, owner)

    def top(self, nodes, owner, depth, stack):
        """Top-level `import file` replaced by the file's own top level (site blocks, snippets)."""
        names = {_snippet_name(n) for n in nodes} - {None}
        out = []
        for node in nodes:
            node = {**node, 'file': node.get('file') or owner}
            if node['name'] == 'import' and node['args'] and node['block'] is None and node['args'][0] not in names:
                spliced = None
                for rel in (self.files(node['args'][0], node['file']) if depth < MAX_DEPTH else []):
                    text = self.ex.read(rel)
                    if rel in stack or text is None: continue
                    try: tree = caddy_parse(self.ex.caddy_env(text, rel))
                    except ValueError: continue
                    spliced = (spliced or []) + self.top(self.substitute(tree, node['args'][1:]), rel, depth + 1, stack + (rel,))
                if spliced is not None:
                    out.extend(spliced)
                    continue
            if node['block'] is not None:
                node['block'] = self.mark(node['block'], node['file'])
            out.append(node)
        return out

    def mark(self, nodes, file):
        return [{**n, 'file': n.get('file') or file, 'block': self.mark(n['block'], n.get('file') or file)
                 if n['block'] is not None else None} for n in nodes]

    def substitute(self, nodes, args):
        """{args[0]} / {args.0} / {args[:]} of an import with arguments."""
        def one(token):
            token = re.sub(r'\{args\[(\d+)\]\}|\{args\.(\d+)\}',
                           lambda m: args[int(m.group(1) or m.group(2))] if int(m.group(1) or m.group(2)) < len(args) else '', token)
            return token
        def many(tokens):
            out = []
            for t in tokens:
                m = re.fullmatch(r'\{args\[(\d*):(\d*)\]\}', t)
                if m:
                    out.extend(args[int(m.group(1) or 0):int(m.group(2)) if m.group(2) else None])
                else:
                    out.append(one(t))
            return out
        result = []
        for n in nodes:
            words = many([n['name']] + n['args'])
            if not words: continue
            result.append({**n, 'name': words[0], 'args': words[1:],
                           'block': self.substitute(n['block'], args) if n['block'] is not None else None})
        return result

    def expand(self, nodes, depth, stack=()):
        """Every `import snippet` / `import file` inside blocks replaced by its directives."""
        out = []
        for node in nodes:
            if node['name'] == 'import' and node['args'] and node['block'] is None:
                name, args = node['args'][0], node['args'][1:]
                if name in self.snippets and depth < MAX_DEPTH and name not in stack:
                    body = self.mark(copy.deepcopy(self.snippets[name]), node['file'])
                    out.extend(self.expand(self.substitute(body, args), depth + 1, stack + (name,)))
                    continue
                spliced = False
                for rel in (self.files(name, node['file']) if depth < MAX_DEPTH else []):
                    text = self.ex.read(rel)
                    if text is None or rel in stack: continue
                    try: tree = caddy_parse(self.ex.caddy_env(text, rel))
                    except ValueError: continue
                    out.extend(self.expand(self.substitute(self.mark(tree, rel), args), depth + 1, stack + (rel,)))
                    spliced = True
                if not spliced:
                    self.unresolved.append((node['file'], node['line'], name))
                    out.append({**node, 'unresolved': True})
                continue
            if node['block'] is not None:
                node = {**node, 'block': self.expand(node['block'], depth, stack)}
            out.append(node)
        return out

    # global options and addresses
    @staticmethod
    def global_options(block):
        options = {'order': []}
        for node in block:
            name, args = node['name'], node['args']
            if name == 'auto_https' and args: options['auto_https'] = args[0]
            elif name in ('http_port', 'https_port') and args and args[0].isdigit(): options[name] = int(args[0])
            elif name == 'order' and args: options['order'].append(args)
        return options

    @staticmethod
    def order(rules):
        names = list(ORDER)
        for rule in rules:
            name, where = rule[0], rule[1:]
            if name in names: names.remove(name)
            if where[:1] == ['first']: names.insert(0, name)
            elif where[:1] == ['last'] or len(where) < 2 or where[1] not in names: names.append(name)
            else: names.insert(names.index(where[1]) + (where[0] == 'after'), name)
        return {name: float(i) for i, name in enumerate(names)}

    def position(self, name):
        name = ALIASES.get(name, name)
        if name in self.positions: return self.positions[name]
        return self.positions['forward_auth'] + 0.5     # a plugin directive without an `order`: in front, as a middleware

    def addresses(self, node):
        words = [w for token in [node['name']] + node['args'] for w in token.split(',') if w]
        http_port, https_port = self.options.get('http_port', 80), self.options.get('https_port', 443)
        out = []
        for word in words:
            scheme, rest = (word.split('://', 1) + [''])[:2] if '://' in word else (None, word)
            path = None
            if '/' in rest:
                rest, path = rest.split('/', 1)
                path = '/' + path
            m = re.fullmatch(r'(\[[^\]]*\]|[^:]*)(?::([^:]+))?', rest)
            host, port = (m.group(1), m.group(2)) if m else (rest, None)
            unresolved = host if '{' in host else None
            host = host.strip('[]').lower()
            port = int(port) if port and port.isdigit() else None
            if scheme == 'https': tls = True
            elif scheme == 'http': tls = False
            elif port is not None: tls = port == https_port or (bool(host) and port != http_port and self.options.get('auto_https') != 'off')
            else: tls = bool(host) and self.options.get('auto_https') != 'off'
            if port is None: port = https_port if tls else http_port
            scope, reason = caddy_path(path + ('' if path.endswith('*') else '*')) if path else ({'prefix': '/'}, None)
            out.append({'host': None if unresolved or not host else host, 'host_unresolved': unresolved, 'listen': [port],
                        'tls': tls, 'scope': scope, 'problem': reason, 'text': word})
        return out

    # directives -> routes
    def routes(self, nodes, matchers, ordered=True, depth=0):
        routes = []
        for index, node in enumerate(nodes):
            route = self.route(node, matchers, depth)
            if route: routes.append((index, route))
        if not ordered:
            return [r for _, r in routes]

        def single_path(route):
            match = route.get('match')
            if match and len(match) == 1 and set(k for k in match[0] if not k.startswith('_')) == {'path'} \
                    and len(match[0]['path']) == 1:
                return str(match[0]['path'][0])
            return ''

        def compare(a, b):
            (ia, ra), (ib, rb) = a, b
            pa, pb = self.position(ra['_directive']), self.position(rb['_directive'])
            if pa != pb: return -1 if pa < pb else 1
            sa, sb = single_path(ra), single_path(rb)
            if not sa and not sb:
                ha, hb = bool(ra.get('match')), bool(rb.get('match'))
                return -1 if ha and not hb else 1 if hb and not ha else (ia > ib) - (ia < ib)
            if sa and sb and sa.rstrip('*') == sb.rstrip('*') and len(sa) != len(sb):
                return -1 if len(sa) < len(sb) else 1
            if len(sa) != len(sb): return -1 if len(sa) > len(sb) else 1
            return (ia > ib) - (ia < ib)
        return [r for _, r in sorted(routes, key=functools.cmp_to_key(compare))]

    def matcher_token(self, node, matchers):
        """-> (match list | None, remaining args)."""
        args = list(node['args'])
        if not args: return None, args
        first = args[0]
        lone_path = len(args) == 1 and first.startswith('/') and node['name'] in SINGLE_ARG_NOT_MATCHER
        if first == '*': return None, args[1:]
        if first.startswith('@'):
            found = matchers.get(first[1:])
            return [found if found is not None else {'unknown_matcher': True, '_file': node['file'], '_line': node['line']}], args[1:]
        if first.startswith('/') and not lone_path:
            return [{'path': [first], '_file': node['file'], '_line': node['line']}], args[1:]
        return None, args

    def route(self, node, matchers, depth):
        name, line, file = node['name'], node['line'], node['file']
        if not name or name.startswith('@') or name in BENIGN or _snippet_name(node) or _route_name(node):
            return None
        where = {'_file': file, '_line': line, '_directive': name}
        if node.get('unresolved'):
            return {'match': None, 'handle': [{'handler': '_unknown', 'name': 'import', **where}], **where}
        match, args = self.matcher_token(node, matchers)
        block = node['block'] or []
        route = {'match': match, **where}
        if name == 'reverse_proxy':
            ups = list(args) + [a for child in block if child['name'] == 'to' for a in child['args']]
            fastcgi = any(c['name'] == 'transport' and c['args'][:1] == ['fastcgi'] for c in block)
            route['handle'] = [{'handler': 'php_fastcgi' if fastcgi else 'reverse_proxy', 'upstreams': ups,
                                'dynamic': any(c['name'] == 'dynamic' for c in block), **where}]
        elif name == 'php_fastcgi':
            route['handle'] = [{'handler': 'php_fastcgi', **where}]
        elif name == 'forward_auth':
            route['handle'] = [{'handler': 'forward_auth', 'upstreams': list(args), **where}]
        elif name in ('basic_auth', 'basicauth'):
            route['handle'] = [{'handler': 'authentication', 'basic': True, **where}]
        elif name == 'respond':
            status, body = None, None
            for a in args:
                if re.fullmatch(r'\d{3}', a) and status is None and (body is not None or len(args) == 1): status = int(a)
                elif body is None: body = a
            close = any(c['name'] == 'close' for c in block)
            route['handle'] = [{'handler': 'static_response', 'status_code': status or 200, 'abort': close, **where}]
        elif name == 'abort':
            route['handle'] = [{'handler': 'static_response', 'abort': True, **where}]
        elif name == 'error':
            status = next((int(a) for a in args if re.fullmatch(r'\d{3}', a)), 500)
            route['handle'] = [{'handler': 'error', 'status_code': status, **where}]
        elif name == 'redir':
            code = {'permanent': 301, 'temporary': 302, 'html': 200}.get(args[1] if len(args) > 1 else '', None)
            if code is None: code = int(args[1]) if len(args) > 1 and args[1].isdigit() else 302
            route['handle'] = [{'handler': 'static_response', 'status_code': code, **where}]
        elif name in ('file_server', 'acme_server', 'metrics'):
            route['handle'] = [{'handler': 'file_server', **where}]
        elif name == 'rewrite':
            if not args: return None
            route['handle'] = [{'handler': 'rewrite', 'uri': args[-1], **where}]
        elif name == 'uri':
            op = args[0] if args else ''
            if op == 'strip_prefix' and len(args) > 1:
                route['handle'] = [{'handler': 'rewrite', 'strip_path_prefix': args[1], **where}]
            elif op == 'query':
                return None
            else:
                route['handle'] = [{'handler': 'rewrite', 'problem': f'uri {op} is not modelled', **where}]
        elif name == 'try_files':
            route['handle'] = [{'handler': 'rewrite', 'conditional': True, **where}]
        elif name in ('handle', 'handle_path', 'route'):
            inner = self.routes(block, matchers, ordered=name != 'route', depth=depth + 1)
            if name == 'handle_path':
                pattern = (match or [{}])[0].get('path', [''])[0] if match and len(match) == 1 else ''
                prefix = str(pattern).rstrip('*')
                inner = [{'match': None, '_directive': 'uri', '_file': file, '_line': line,
                          'handle': [{'handler': 'rewrite', 'strip_path_prefix': prefix, **where}]}] + inner
            route['handle'] = [{'handler': 'subroute', 'routes': inner, **where}]
            if name != 'route': route['group'] = 'handle'
        elif name == 'invoke':
            body = self.named_routes.get(args[0]) if args else None
            if body is None:
                route['handle'] = [{'handler': '_unknown', 'name': 'invoke', **where}]
            else:
                route['handle'] = [{'handler': 'subroute', 'routes': self.routes(self.mark(body, file), matchers, depth=depth + 1), **where}]
        else:
            route['handle'] = [{'handler': '_unknown', 'name': name, **where}]
        return route

    @staticmethod
    def matchers(body):
        """Named matcher definitions of a site (@name type args / @name { ... })."""
        found = {}

        def add(s, kind, args, block):
            kind = kind.lower()
            if kind == 'not':
                sub = {}
                if block is not None:
                    for child in block: add(sub, child['name'], child['args'], child['block'])
                elif args:
                    add(sub, args[0], args[1:], None)
                s.setdefault('not', []).append(sub)
            elif kind in ('path', 'host', 'method'):
                s.setdefault(kind, []).extend(args)
            elif kind in REMOTE:
                s.setdefault(kind, {'ranges': []})['ranges'].extend(args)
            else:
                s[kind] = args or True
        for node in _walk_nodes(body):
            if not (node['name'] or '').startswith('@') or len(node['name']) < 2: continue
            s = {'_file': node.get('file'), '_line': node['line']}
            if node['block'] is not None:
                for child in node['block']: add(s, child['name'], child['args'], child['block'])
            elif node['args'] and node['args'][0].startswith('/'):
                s['path'] = list(node['args'])
            elif len(node['args']) == 1 and node['args'][0] not in ('*',):
                s['expression'] = node['args']
            elif node['args']:
                add(s, node['args'][0], node['args'][1:], None)
            found[node['name'][1:]] = s
        return found


# ---------- Caddy JSON -> routes ----------

def _json_line(text, needle):
    at = text.find(needle) if needle else -1
    return text.count('\n', 0, at) + 1 if at >= 0 else 1


def json_routes(routes, text, rel):
    out = []
    for route in routes if isinstance(routes, list) else []:
        if not isinstance(route, dict): continue
        handlers = []
        for h in route.get('handle') or []:
            if not isinstance(h, dict): continue
            name = str(h.get('handler') or '')
            where = {'_file': rel, '_directive': name}
            if name == 'reverse_proxy':
                dials = [str(u.get('dial')) for u in h.get('upstreams') or [] if isinstance(u, dict) and u.get('dial')]
                where['_line'] = _json_line(text, json.dumps(dials[0]) if dials else '"reverse_proxy"')
                transport = (h.get('transport') or {}).get('protocol') if isinstance(h.get('transport'), dict) else None
                auth = h.get('handle_response') and str((h.get('rewrite') or {}).get('method') or '').upper() == 'GET'
                kind = 'forward_auth' if auth else 'php_fastcgi' if transport == 'fastcgi' else 'reverse_proxy'
                handlers.append({'handler': kind, 'upstreams': dials, 'dynamic': bool(h.get('dynamic_upstreams')), **where})
                continue
            where['_line'] = _json_line(text, f'"{name}"')
            if name == 'subroute':
                handlers.append({'handler': 'subroute', 'routes': json_routes(h.get('routes'), text, rel), **where})
            elif name == 'authentication':
                basic = 'http_basic' in (h.get('providers') or {})
                handlers.append({'handler': 'authentication', 'basic': basic, **where} if basic else
                                {'handler': '_unknown', 'name': 'authentication', **where})
            elif name == 'static_response':
                status = h.get('status_code')
                status = int(status) if str(status or '').isdigit() else 200
                handlers.append({'handler': 'static_response', 'status_code': status, 'abort': bool(h.get('abort') or h.get('close')), **where})
            elif name == 'error':
                status = h.get('status_code')
                handlers.append({'handler': 'error', 'status_code': int(status) if str(status or '').isdigit() else 500, **where})
            elif name == 'rewrite':
                if h.get('strip_path_suffix') or h.get('uri_substring') or h.get('path_regexp'):
                    handlers.append({'handler': 'rewrite', 'problem': 'rewrite by suffix, substring or regular expression is not modelled', **where})
                else:
                    if h.get('strip_path_prefix'):
                        handlers.append({'handler': 'rewrite', 'strip_path_prefix': h['strip_path_prefix'], **where})
                    if h.get('uri'):
                        handlers.append({'handler': 'rewrite', 'uri': h['uri'], **where})
            elif name in ('file_server', 'acme_server', 'metrics'):
                handlers.append({'handler': 'file_server', **where})
            elif name in BENIGN_HANDLERS:
                continue
            else:
                handlers.append({'handler': '_unknown', 'name': name, **where})
        match = [dict(m, _file=rel, _line=1) for m in route.get('match') or [] if isinstance(m, dict)] or None
        out.append({'match': match, 'handle': handlers, 'group': route.get('group'), '_file': rel,
                    '_line': handlers[0]['_line'] if handlers else 1, '_directive': 'route'})
    return out


# ---------- evaluator: routes -> leaves ----------

TERMINAL = {'reverse_proxy': 'proxy', 'php_fastcgi': 'php', 'static_response': 'respond', 'error': 'error',
            'file_server': 'static'}


def evaluate(routes, scope, problem=None):
    """Caddy routes -> the terminal handlers a request can reach, in the order Caddy tries them."""
    leaves = []
    ctx = {'scope': scope, 'problem': problem, 'hosts': None, 'conds': [], 'methods': None, 'excluded': [],
           'map': PathMap(), 'mws': []}
    _walk(routes, ctx, (), leaves)
    return leaves


def _alternatives(match, ctx):
    if not match:
        return [dict(ctx)]
    out = []
    for s in match:
        if s.get('unknown_matcher'):
            out.append({**ctx, 'conds': ctx['conds'] + [{'type': 'matcher', 'negated': False, 'file': s.get('_file'),
                                                         'line': s.get('_line')}]})
            continue
        c = convert_set(s)
        for path in (c['paths'] if c['paths'] is not None else [(None, None)]):
            matcher, reason = path
            alt = dict(ctx)
            if reason:
                alt['scope'], alt['problem'] = None, ctx['problem'] or reason
            elif matcher is not None and ctx['scope'] is not None:
                alt['scope'] = ctx['map'].back(matcher, ctx['scope'])
                if alt['scope'] is None: continue
            if c['hosts']: alt['hosts'] = tuple(c['hosts'])
            if c['methods'] is not None:
                alt['methods'] = c['methods'] if ctx['methods'] is None else ctx['methods'] & c['methods']
            alt['conds'] = ctx['conds'] + c['conds']
            excluded = [ctx['map'].back(e, ctx['scope']) for e in c['excluded']] if ctx['scope'] is not None else []
            alt['excluded'] = ctx['excluded'] + [e for e in excluded if e]
            out.append(alt)
    return out


def _walk(routes, ctx, key, leaves):
    level_map, level_mws = ctx['map'], list(ctx['mws'])
    for i, route in enumerate(routes):
        alts = _alternatives(route.get('match'), {**ctx, 'map': level_map})
        # a route that ends in a handler answering the request: its rewrites and middlewares never reach later routes
        ends = any(h['handler'] in TERMINAL or h['handler'] == 'subroute' for h in route.get('handle') or [])
        for alt in alts:
            whole = (alt['scope'] == ctx['scope'] and alt['conds'] == ctx['conds'] and alt['hosts'] == ctx['hosts']
                     and alt['methods'] == ctx['methods'] and alt['excluded'] == ctx['excluded'] and len(alts) == 1)
            local = {**alt, 'map': level_map.copy(), 'mws': list(level_mws)}
            for j, h in enumerate(route.get('handle') or []):
                kind = h['handler']
                here = key + (i, j)
                where = {'file': h['_file'], 'line': h['_line'], 'directive': h['_directive'], 'key': here}
                if kind == 'rewrite':
                    if h.get('conditional') or h.get('problem') and not whole:
                        mw = {'kind': h['_directive'], **where, **_scope_of(local)}
                        local['mws'].append(mw)
                        if not ends: level_mws.append(mw)
                        continue
                    if local['scope'] is not None:
                        if h.get('problem'): local['map'].fail(h['problem'])
                        if h.get('strip_path_prefix'): local['map'].strip(h['strip_path_prefix'], local['scope'])
                        if h.get('uri'): local['map'].rewrite_to(h['uri'])
                    if ends:
                        pass
                    elif whole:
                        level_map = local['map'].copy()
                    else:
                        level_mws.append({'kind': 'rewrite', **where, **_scope_of(local)})
                elif kind in ('authentication', 'forward_auth', '_unknown'):
                    name = ('auth_basic' if h.get('basic') else 'auth_request' if kind == 'forward_auth'
                            else h.get('name') or kind)
                    mw = {'kind': name, **where, **_scope_of(local)}
                    local['mws'].append(mw)
                    if not ends: level_mws.append(mw)
                elif kind == 'subroute':
                    _walk(h.get('routes') or [], local, here, leaves)
                    break
                elif kind in TERMINAL:
                    action = 'abort' if kind == 'static_response' and h.get('abort') else TERMINAL[kind]
                    leaves.append({**_scope_of(local), 'action': action, **where, 'status': h.get('status_code'),
                                   'upstreams': h.get('upstreams') or [], 'dynamic': h.get('dynamic'),
                                   'map': local['map'].copy(), 'mws': list(local['mws'])})
                    break


def _scope_of(ctx):
    return {k: ctx[k] for k in ('scope', 'problem', 'hosts', 'conds', 'methods', 'excluded')}


# ---------- leaves -> nginx-shaped rules ----------

def _hosts_meet(a, b):
    if not a or not b: return True
    return any(x == y or fnmatch.fnmatchcase(x, y) or fnmatch.fnmatchcase(y, x) for x in a for y in b)


def _extra(a, b):
    """Conditions of leaf a beyond those it shares with leaf b (the matchers on b's own way)."""
    return [c for c in a['conds'] if c not in b['conds']]


def _narrows(a, b):
    """Does leaf a take only some methods of the requests leaf b takes?"""
    return a['methods'] is not None and a['methods'] != b['methods']


def _excluded_from(leaf, scope):
    """Does a `not path` of the leaf take the scope away from it?"""
    return any(covers(e, scope) for e in leaf['excluded'])


def _guard_controls(conds, controls, conditions, mode):
    """mode own: the matchers that lead to the rule; guard: an earlier handler takes the requests matching them;
    auth: a middleware applies only to requests matching them."""
    deny_all = False
    for c in conds:
        conditions.add(condition_name(c))
        if c['type'] != 'remote_ip': continue
        where = {'file': c.get('file'), 'line': c.get('line')}
        allow = (mode == 'own' and not c['negated']) or (mode in ('guard', 'auth') and c['negated'])
        for value in c.get('ranges') or []:
            controls.append({'directive': 'allow' if allow else 'deny', **where, 'value': value})
        if mode == 'guard' and c['negated']:
            deny_all = where
    if deny_all:
        controls.append({'directive': 'deny', **deny_all, 'value': 'all'})


def _entry(leaf):
    kind, value = _kv(leaf['scope'])
    entry = {kind: value}
    if leaf['action'] in ('respond', 'error') and leaf.get('status') in (403, 404):
        entry['status'] = leaf['status']
    entry.update(file=leaf['file'], line=leaf['line'])
    if leaf['action'] in ('proxy', 'php'):
        entry['overridden'] = True
    return entry


def _local_status(leaf):
    return '444' if leaf['action'] == 'abort' else str(leaf.get('status') or 200)


def judge(leaf, scope, leaves, split):
    """What reaches `leaf` for the paths of `scope`: (controls, conditions, shadowed, local response, earlier leaf that
    takes everything, methods left to it)."""
    controls, conditions, shadowed = [], set(), []
    methods = set(leaf['methods']) if leaf['methods'] is not None else None
    _guard_controls(leaf['conds'], controls, conditions, 'own')
    for mw in leaf['mws']:
        if not _hosts_meet(mw['hosts'], leaf['hosts']): continue
        if mw['scope'] is not None and meet(mw['scope'], scope) is None: continue
        if mw['scope'] is not None and not covers(mw['scope'], scope) and mw['kind'] not in REWRITES:
            continue      # narrower: a rule of its own (a rewrite of part of the paths stays a control, as nginx "if")
        extra = [c for c in mw['conds'] if c not in leaf['conds']]
        if mw['kind'] in ('auth_basic', 'auth_request'):
            _guard_controls(extra, controls, conditions, 'auth')
        else:
            conditions.update(condition_name(c) for c in extra)
        controls.append({'directive': mw['kind'], 'file': mw['file'], 'line': mw['line']})
    for scope_split in split:
        if scope_split != scope and covers(scope, scope_split):
            entry = {**dict([_kv(scope_split)]), 'file': leaf['file'], 'line': leaf['line'], 'overridden': True}
            if entry not in shadowed: shadowed.append(entry)
    for e in leaf['excluded']:
        if meet(e, scope) is not None and not covers(e, scope):
            entry = {**dict([_kv(e)]), 'file': leaf['file'], 'line': leaf['line']}
            if entry not in shadowed: shadowed.append(entry)
    for other in leaves:
        if other is leaf or other['key'] >= leaf['key'] or not _hosts_meet(other['hosts'], leaf['hosts']) or other.get('masked'):
            continue
        if other['scope'] is None:
            # an earlier handler whose paths cannot be written (suffix, regular expression): it may take some of these
            controls.append({'directive': other['directive'], 'file': other['file'], 'line': other['line']})
            continue
        if meet(other['scope'], scope) is None or _excluded_from(other, scope): continue
        extra = _extra(other, leaf)
        if any(meet(e, scope) is not None for e in other['excluded']):
            extra = extra + [{'type': 'path', 'negated': True, 'file': other['file'], 'line': other['line']}]
        narrows = _narrows(other, leaf)
        if covers(other['scope'], scope):
            if not extra and narrows:
                # an earlier handler for some methods only: the rest of the methods still come here
                methods = (methods if methods is not None else set(METHODS)) - other['methods']
                if methods: continue
            if not extra:
                if other['action'] in ('respond', 'error', 'abort'):
                    controls.append({'directive': other['directive'], 'file': other['file'], 'line': other['line']})
                    return controls, conditions, shadowed, _local_status(other), None, methods
                return controls, conditions, shadowed, None, other, methods
            if narrows:
                extra = extra + [{'type': 'method', 'negated': False, 'file': other['file'], 'line': other['line']}]
            _guard_controls(extra, controls, conditions, 'guard')
        elif not extra and not narrows:
            entry = _entry(other)
            if entry not in shadowed: shadowed.append(entry)
    return controls, conditions, shadowed, None, None, methods


def splits(leaf, leaves):
    """Narrower paths that an earlier conditional handler or a middleware treats differently: each gets a rule."""
    out = []
    candidates = [mw for mw in leaf['mws'] if mw['scope'] is not None and mw['kind'] not in REWRITES
                  and _hosts_meet(mw['hosts'], leaf['hosts'])]
    candidates += [o for o in leaves if o is not leaf and o['key'] < leaf['key'] and o['scope'] is not None
                   and _hosts_meet(o['hosts'], leaf['hosts']) and (_extra(o, leaf) or _narrows(o, leaf))]
    for c in candidates:
        if c['scope'] != leaf['scope'] and covers(leaf['scope'], c['scope']) and c['scope'] not in out \
                and not _excluded_from(leaf, c['scope']):
            out.append(c['scope'])
    return out


def upstream_target(token):
    """A reverse_proxy upstream -> (host, port, problem)."""
    t = str(token)
    if t.startswith(('unix/', 'unix+h2c/')): return None, None, 'upstream is a unix socket; the service behind it is not known'
    if ENV.search(t): return None, None, 'target address is set by an environment variable'
    if '{' in t: return None, None, 'target address uses a placeholder'
    if t.startswith(':'): t = 'localhost' + t
    t = re.sub(r'^(h2c|srv\+http|srv\+https)://', 'http://', t)
    host, port, _, problem = host_of(t)
    return host, port, problem


def emit(ex, rel, gateway, sites):
    """sites: [{'addresses': [...], 'leaves': [...]}] -> rules added to the extractor like nginx locations."""
    blocked_hosts, forwarding = [], set()
    for index, site in enumerate(sites):
        if any(l['action'] == 'proxy' for l in site['leaves']):
            forwarding.add(index)
            continue
        for l in site['leaves']:
            if l['action'] in ('respond', 'error') and l.get('status') in (403, 404) and l['scope'] is not None and not l['conds']:
                entry = {**dict([_kv(l['scope'])]), 'status': l['status'], 'file': l['file'], 'line': l['line']}
                for address in site['addresses']:
                    label = ' '.join(l['hosts'] or ()) or address['host'] or address['host_unresolved']
                    if label: blocked_hosts.append((index, label, entry))
    rules = []
    for index, site in enumerate(sites):
        leaves = site['leaves']
        for leaf in leaves:
            # never reached: an earlier handler takes all of its requests (it is not what answers them)
            leaf['masked'] = leaf['scope'] is not None and any(
                o['key'] < leaf['key'] and o['scope'] is not None and _hosts_meet(o['hosts'], leaf['hosts'])
                and covers(o['scope'], leaf['scope']) and not _extra(o, leaf) and not _narrows(o, leaf)
                and not o['excluded'] for o in leaves)
        for leaf in leaves:
            if leaf['action'] == 'php':
                ex.skip(KIND, leaf['file'], leaf['line'], 'php_fastcgi / fastcgi transport hands requests to a FastCGI '
                        'server; not modelled as an HTTP route', leaf['directive'])
            if leaf['action'] != 'proxy': continue
            label = leaf['directive'] + ' ' + ' '.join(map(str, leaf['upstreams']))
            if leaf['scope'] is None:
                ex.skip(KIND, leaf['file'], leaf['line'], leaf['problem'] or 'path is not known', label)
                continue
            if leaf['dynamic']:
                ex.skip(KIND, leaf['file'], leaf['line'], 'dynamic upstreams: the target is looked up at run time', label)
                continue
            if not leaf['upstreams']:
                ex.skip(KIND, leaf['file'], leaf['line'], 'reverse_proxy without an upstream', label)
                continue
            found, problem = [], None
            for token in leaf['upstreams']:
                host, port, problem = upstream_target(token)
                if problem: break
                if (host, port) not in found: found.append((host, port))
            if problem:
                ex.skip(KIND, leaf['file'], leaf['line'], problem, label)
                continue
            if len({h for h, _ in found}) > 1:
                ex.skip(KIND, leaf['file'], leaf['line'], 'upstreams of different hosts (load balanced): the target is not '
                        'one service', label)
                continue
            host, port = found[0] if len(found) == 1 else (found[0][0], None)
            target = ex.target(host, port, leaf['file'], leaf['line'], KIND, label)
            if target is False: continue
            upstream = upstream_of(host, port)
            split = splits(leaf, leaves)
            for scope in [leaf['scope']] + split:
                rewrite = leaf['map'].rewrite(scope)
                if rewrite.problem:
                    ex.skip(KIND, leaf['file'], leaf['line'], rewrite.problem, label)
                    break
                controls, conditions, shadowed, local, dead, methods = judge(leaf, scope, leaves, split)
                if dead is not None:
                    if scope == leaf['scope']:
                        ex.skip(KIND, leaf['file'], leaf['line'], f'requests for this path are answered earlier by '
                                f'{dead["directive"]} ({dead["file"]}:{dead["line"]})', label)
                        break
                    continue
                for address in site['addresses']:
                    if address['problem']:
                        ex.skip(KIND, leaf['file'], leaf['line'], address['problem'], address['text'])
                        continue
                    base = meet(address['scope'], scope)
                    if base is None: continue
                    hosts = list(leaf['hosts'] or ()) or [address['host']]
                    for host_name in hosts:
                        where = {**(entry_of_host(host_name) if host_name else {}), 'listen': address['listen'],
                                 'tls': address['tls'], **({'upstream': upstream} if upstream else {}),
                                 **({'host_unresolved': address['host_unresolved']} if address['host_unresolved'] and not leaf['hosts'] else {})}
                        path = _kv(base)[1]
                        stops = []
                        for peer, peer_host, entry in blocked_hosts:
                            if peer not in forwarding and peer != index and meet(dict([_kv(entry)]), base) is not None:
                                stops.append({**entry, 'host': peer_host})
                        if stops: where['peer_stops'] = stops
                        where['access_controls'] = controls
                        where['unrestricted'] = all(c['directive'] == 'allow' and c.get('value') == 'all' for c in controls)
                        where['host_independent'] = (len(sites) == 1 and not host_name and not where.get('host_unresolved'))
                        where['denied'] = bool(controls) and all(c['directive'] == 'deny' and c.get('value') == 'all' for c in controls)
                        if local: where['local_response'] = local
                        rules.append((0 if 'exact' in base else 1, -len(path), leaf['line'], base, target, rewrite, where,
                                      shadowed, leaf['file'], tuple(sorted(conditions)), methods))
    for _, _, line, matcher, target, rewrite, where, shadowed, file, conditions, methods in sorted(rules, key=lambda r: r[:3]):
        ex.add(KIND, gateway, file, line, matcher, target, rewrite, methods=sorted(methods) if methods else None,
               where=where, shadowed=shadowed, conditions=conditions)


# ---------- entry points ----------

def is_caddy_json(text):
    if not text or '"apps"' not in text or '"http"' not in text: return None
    try: doc = json.loads(text)
    except ValueError: return None
    http = (doc.get('apps') or {}).get('http') if isinstance(doc, dict) and isinstance(doc.get('apps'), dict) else None
    return doc if isinstance(http, dict) else None


def imports_of(ex, rel, text):
    """Repository files a Caddyfile imports (they are read through it, not again on their own)."""
    try: tree = caddy_parse(ex.caddy_env(text, rel))
    except ValueError: return set()
    snippets = {_snippet_name(n) for n in _walk_nodes(tree)} - {None}
    found = set()
    for node in _walk_nodes(tree):
        if node['name'] == 'import' and node['args'] and node['args'][0] not in snippets:
            found.update(ex.caddy_include(node['args'][0], rel))
    return found


def read_caddyfile(ex, rel, text):
    try:
        caddyfile = Caddyfile(ex, rel, text)
    except ValueError as exc:
        return ex.skip(KIND, rel, 1, f'configuration could not be parsed ({exc})')
    for file, line, name in caddyfile.unresolved:
        ex.skip(KIND, file, line, 'imported file or snippet is not in the repository (what it adds is not known)', 'import ' + name)
    sites = []
    for addresses, body, _ in caddyfile.sites:
        routes = caddyfile.routes(body, Caddyfile.matchers(body))
        sites.append({'addresses': addresses, 'leaves': evaluate(routes, {'prefix': '/'})})
    emit(ex, rel, ex.gateway_name(rel, KIND), sites)


def read_caddy_json(ex, rel, text, doc):
    text = ex.caddy_env(text, rel)
    try: doc = json.loads(text)
    except ValueError: pass
    servers = ((doc.get('apps') or {}).get('http') or {}).get('servers') or {}
    sites = []
    for name, server in sorted(servers.items()) if isinstance(servers, dict) else []:
        if not isinstance(server, dict): continue
        ports = sorted({int(p) for a in server.get('listen') or [] for p in [str(a).rsplit(':', 1)[-1]] if p.isdigit()})
        disabled = bool((server.get('automatic_https') or {}).get('disable'))
        tls = bool(server.get('tls_connection_policies')) or (443 in ports and not disabled)
        address = {'host': None, 'host_unresolved': None, 'listen': ports, 'tls': tls, 'scope': {'prefix': '/'},
                   'problem': None, 'text': name}
        sites.append({'addresses': [address], 'leaves': evaluate(json_routes(server.get('routes'), text, rel), {'prefix': '/'})})
    emit(ex, rel, ex.gateway_name(rel, KIND), sites)


def read_caddy_files(ex, rels, force=False):
    """Caddyfiles and Caddy JSON files found by name (or declared): each read once, through the file importing it."""
    texts = {rel: ex.read(rel) for rel in rels}
    imported = set()
    for rel, text in texts.items():
        if text and not is_caddy_json(text):
            imported |= imports_of(ex, rel, text) - {rel}
    for rel, text in texts.items():
        if text is None:
            if force: ex.skip(KIND, rel, 1, 'declared gateway file could not be read')
            continue
        if rel in imported and not force:
            continue
        doc = is_caddy_json(text)
        if doc is not None:
            ex.guard(rel, read_caddy_json, ex, rel, text, doc)
        elif not rel.lower().endswith('.json'):
            ex.guard(rel, read_caddyfile, ex, rel, text)


def caddy_file_name(rel):
    """Caddyfile, *.Caddyfile, Caddyfile.* (any case) or caddy.json."""
    name = rel.rsplit('/', 1)[-1].lower()
    return name == 'caddyfile' or name.endswith('.caddyfile') or name.startswith('caddyfile.') or name == 'caddy.json'
