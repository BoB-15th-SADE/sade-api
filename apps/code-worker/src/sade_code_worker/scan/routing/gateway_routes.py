"""Gateway routing rules read from configuration -> a SADE dashboard route map (route-map.json, version 1).

A gateway receives a request on one path and forwards it to another service, often on another path
(/api/orders/1 at the gateway -> /orders/1 at order-service). The rules are written in configuration files:

  Spring Cloud Gateway  application*.yml / *.properties (spring.cloud.gateway[.server.webflux|webmvc].routes)
                        and Java/Kotlin RouteLocatorBuilder code
  Netflix Zuul          zuul.routes.* in application*.yml / *.properties
  nginx                 location + proxy_pass (+ rewrite) in *.conf
  Kong                  declarative kong.yml (_format_version)
  Kubernetes            Ingress (pathType, nginx rewrite-target) and Gateway API HTTPRoute

Only rules that can be written exactly in the route-map format are emitted. Regular-expression paths, targets built
from variables, unknown rewrites and the like are listed in "skipped" with the reason; nothing is guessed.
Rules are declarations, not proof that traffic took that path.

Each rule's evidence also says where the request enters (host / host_pattern, listen ports, tls, ingress_class) and for
which environment the file is written (env, stage = live | dev: a Spring profile, or a dev/prod word in the path).
Rules of different environments are all kept. A sade-routing.yml at the repository root can name gateway files the
search does not find, their role (edge = reachable from outside, internal) and public hosts (see routing_ir).
"""
import fnmatch
import ipaddress
import json
import os
import re
import urllib.parse
from pathlib import PurePosixPath

MAX_FILES = 3000
MAX_BYTES = 2_000_000
SKIP_DIRS = {'vendor', 'node_modules', 'target', 'build', 'testdata', '.git', 'dist', 'bin', 'obj', '.venv', 'venv',
             '__pycache__', 'site-packages', 'coverage', '.gradle', '.idea', 'out'}
GENERIC_DIRS = {'conf', 'config', 'configs', 'conf.d', 'etc', 'deploy', 'deployment', 'deployments', 'docker', 'sites-enabled',
                'sites-available', 'templates', 'k8s', 'kubernetes', 'manifests', 'helm', 'charts', 'infra', 'resources', 'main',
                'src', 'base', 'overlays', 'nginx', 'kong', 'ingress', 'gateway-config', '.'}
METHODS = {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE'}
BODY_FILTERS = {'modifyrequestbody', 'modifyresponsebody', 'cacherequestbody'}
# predicates that split traffic but do not decide who may send it: not a condition on being reachable
NOT_ACCESS_CONDITIONS = {'weight'}
# who may reach a route, set beside the route instead of in it: read as an access condition the scan does not model
KONG_ACCESS_PLUGINS = {'ip-restriction': 'remoteaddr', 'request-termination': 'request-termination'}
INGRESS_SOURCE_RANGES = {        # Ingress controller annotations that limit client addresses
    'nginx.ingress.kubernetes.io/whitelist-source-range', 'nginx.ingress.kubernetes.io/allowlist-source-range',
    'nginx.ingress.kubernetes.io/denylist-source-range', 'ingress.kubernetes.io/whitelist-source-range',
    'haproxy.org/allow-list', 'haproxy.org/whitelist', 'haproxy.org/deny-list', 'haproxy.org/blacklist',
    'haproxy-ingress.github.io/allowlist-source-range', 'haproxy-ingress.github.io/whitelist-source-range',
    'haproxy-ingress.github.io/denylist-source-range', 'alb.ingress.kubernetes.io/inbound-cidrs'}
INGRESS_SNIPPETS = ('nginx.ingress.kubernetes.io/server-snippet', 'nginx.ingress.kubernetes.io/configuration-snippet')
LOCAL_HOSTS = {'localhost', '127.0.0.1', '0.0.0.0', '::1', 'host.docker.internal'}
SCOPE = ('Declared gateway forwarding read from configuration by SADE CodeScan. Not proof that traffic reached the '
         'target; rules that could not be written exactly are listed in "skipped", not guessed.')
ENV_WORDS = {'dev', 'develop', 'development', 'local', 'qa', 'stage', 'staging', 'stg', 'prod', 'production', 'prd', 'live',
             'real', 'sandbox', 'uat', 'preprod', 'beta', 'alpha'}
LIVE = {'prod', 'production', 'prd', 'live', 'real'}


def stage_of(env):
    """live when the environment (or profile expression: dev,prod / !dev) includes a live one, else dev."""
    named = {name for negation, name in re.findall(r'(!?)\s*([^\s()!&|,]+)', env) if not negation}
    negated = {name for negation, name in re.findall(r'(!?)\s*([^\s()!&|,]+)', env) if negation}
    return 'live' if named & LIVE or not named and not negated & LIVE else 'dev'


def env_of_path(rel):
    """dev/prod word nearest the file name: deploy/overlays/prod/ingress.yaml -> prod, nginx.dev.conf -> dev."""
    for token in reversed(re.split(r'[/._-]', rel.lower())):
        if token in ENV_WORDS: return token
    return None


def entry_of_host(host):
    """Evidence for a host predicate: a literal name, or a pattern with wildcards."""
    host = str(host).strip().lower()
    return {'host_pattern': host} if re.search(r'[*{}~^$]', host) else {'host': host}


def norm(key):
    return re.sub(r'[-_]', '', str(key)).lower()


# ---------- YAML / properties with line numbers ----------

class Map(dict):
    line = 0


class Seq(list):
    line = 0
    lines = ()


def _yaml_value(node):
    import yaml
    if isinstance(node, yaml.MappingNode):
        out = Map()
        out.line = node.start_mark.line + 1
        for key, value in node.value:
            if key.tag == 'tag:yaml.org,2002:merge':
                merged = _yaml_value(value)
                for item in (merged if isinstance(merged, list) else [merged]):
                    if isinstance(item, dict):
                        for k, v in item.items(): out.setdefault(k, v)
                continue
            k = _yaml_value(key)
            if isinstance(k, (dict, list)): continue
            out[str(k)] = _yaml_value(value)
        return out
    if isinstance(node, yaml.SequenceNode):
        out = Seq(_yaml_value(n) for n in node.value)
        out.line = node.start_mark.line + 1
        out.lines = [n.start_mark.line + 1 for n in node.value]
        return out
    if node.tag.endswith(':bool'):
        return node.value.lower() in ('true', 'yes', 'on', 'y')
    if node.tag.endswith(':int'):
        try: return int(node.value, 0)
        except ValueError: return node.value
    if node.tag.endswith(':null'):
        return None
    return node.value


def load_yaml_docs(text):
    import yaml
    docs = []
    for node in yaml.compose_all(text, Loader=yaml.SafeLoader):
        if node is not None:
            docs.append(_yaml_value(node))
    return docs


def properties_tree(text):
    """a.b[0].c=v lines -> nested Map/Seq (keys kept as written; the first line of each object is its line)."""
    root = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw, number = lines[i], i + 1
        i += 1
        while raw.endswith('\\') and i < len(lines):
            raw = raw[:-1] + lines[i].lstrip()
            i += 1
        line = raw.strip()
        if not line or line[0] in '#!': continue
        m = re.match(r'([^=:\s]+)\s*[=:]\s*(.*)$', line) or re.match(r'(\S+)\s+(.*)$', line)
        if not m: continue
        key, value = m.group(1), m.group(2).strip()
        parts = []
        for piece in key.split('.'):
            for name, index in re.findall(r'([^\[\]]+)|\[(\d+)\]', piece):
                parts.append(name if name else int(index))
        node = root
        for part, nxt in zip(parts, parts[1:]):
            node = node.setdefault(part, {'__line__': number})
            if not isinstance(node, dict): break
        else:
            if parts: node[parts[-1]] = value
    def build(node):
        if not isinstance(node, dict): return node
        line = node.get('__line__', 0)
        items = {k: v for k, v in node.items() if k != '__line__'}
        if items and all(isinstance(k, int) for k in items):
            children = [build(items[k]) for k in sorted(items)]
            out = Seq(children)
            out.line = line
            out.lines = [getattr(c, 'line', 0) or line for c in children]
            return out
        out = Map((str(k), build(v)) for k, v in items.items())
        out.line = line
        return out
    return build(root)


def flatten(doc, prefix=''):
    """Mapping-only levels flattened to dotted keys (Spring allows `cloud.gateway.routes:` as one key)."""
    out = {}
    if isinstance(doc, dict):
        for k, v in doc.items():
            key = f'{prefix}.{k}' if prefix else str(k)
            if isinstance(v, dict) and v:
                out.update(flatten(v, key))
            out[key] = v
    return out


def lookup(flat, *names):
    wanted = {norm(n) for n in names}
    for key, value in flat.items():
        if norm(key) in wanted:
            return key, value
    return None, None


def placeholder(value):
    """${NAME:default} -> default; ${NAME} alone -> None (set at deploy time)."""
    if not isinstance(value, str): return value
    def sub(m):
        inner = m.group(1)
        return inner.split(':', 1)[1] if ':' in inner else '\0'
    out = re.sub(r'\$\{([^{}]*)\}', sub, value)
    return None if '\0' in out else out


# ---------- path patterns and rewrites ----------

LITERAL = re.compile(r'[A-Za-z0-9._~!&\'()+,;=:@%-]+')


def literal_segments(path):
    segs = [s for s in path.strip('/').split('/') if s]
    return segs if all(LITERAL.fullmatch(s) for s in segs) else None


def ant_matcher(pattern):
    """Spring PathPattern / Ant pattern -> route-map matcher, or (None, reason)."""
    p = str(pattern).strip()
    if not p.startswith('/'): p = '/' + p
    p = re.sub(r'\{(\w+):[^{}]*\}', r'{\1}', p)          # {id:[0-9]+} -> {id}
    p = re.sub(r'/\{\*\w+\}$', '/**', p)                 # {*rest} captures the rest of the path
    tail = p.endswith('/**')
    base = p[:-3] if tail else p
    if '**' in base:
        return None, '"**" in the middle of a path pattern'
    segs, n = [], 0
    for seg in base.strip('/').split('/') if base.strip('/') else []:
        if seg == '*':
            n += 1
            segs.append('{p%d}' % n)
        elif '*' in seg or '?' in seg or (('{' in seg or '}' in seg) and not re.fullmatch(r'\{\w+\}', seg)):
            return None, 'wildcard inside a path segment'
        else:
            segs.append(seg)
    base = '/' + '/'.join(segs)
    if any('{' in s for s in segs):
        return ({'template': base, 'tail': True} if tail else {'template': base}), None
    if tail:
        return ({'prefix': '/'} if base == '/' else {'segment_prefix': base}), None
    return {'exact': base}, None


def match_base(matcher):
    value = next(matcher[k] for k in ('exact', 'prefix', 'segment_prefix', 'template') if k in matcher)
    return value


class Rewrite:
    """Path change from gateway to target: replace the leading `old` with `new` ('' / '' = unchanged), or a fixed path."""

    def __init__(self):
        self.old, self.new, self.path, self.problem = '', '', None, None

    def fail(self, reason):
        self.problem = self.problem or reason

    def strip(self, parts, base):
        if self.problem or self.path is not None: return self.fail('StripPrefix after SetPath')
        try: parts = int(parts)
        except (TypeError, ValueError): return self.fail(f'StripPrefix value {parts!r} is not a number')
        if parts <= 0: return
        if self.new:
            segs = literal_segments(self.new)
            if segs is None or len(segs) < parts: return self.fail('StripPrefix after a rewrite that it does not cover')
            self.new = ('/' + '/'.join(segs[parts:])) if segs[parts:] else ''
            return
        segs = [s for s in base.strip('/').split('/') if s]
        lead = segs[len([s for s in self.old.strip('/').split('/') if s]):] if self.old else segs
        if len(lead) < parts or literal_segments('/'.join(lead[:parts])) is None:
            return self.fail('StripPrefix removes path segments that are not fixed text')
        self.old = (self.old.rstrip('/') + '/' + '/'.join(lead[:parts])) if self.old else '/' + '/'.join(lead[:parts])

    def prefix(self, value):
        if self.problem or self.path is not None: return self.fail('PrefixPath after SetPath')
        value = str(value or '').rstrip('/')
        if not value.startswith('/') or literal_segments(value) is None: return self.fail(f'PrefixPath {value!r} is not a fixed path')
        self.new = value + self.new

    def regex(self, pattern, replacement, group_ok=('.*', '/?.*', '/.*', '.+', '(/.*)?', '(/|$)(.*)')):
        """`<literal>(?<name>.*)` -> `<literal2>${name}` (also nginx `^/api/(.*)$` -> `/$1`)."""
        if self.problem or self.path is not None: return self.fail('rewrite after SetPath')
        pattern, replacement = str(pattern).strip(), str(replacement).strip().replace('$\\{', '${')
        m = re.fullmatch(r'\^?((?:[A-Za-z0-9._~/-]|\\[./-])*)\((\?(?:P?<(\w+)>))?(.*?)\)\$?', pattern)
        if not m or m.group(4) not in group_ok:
            return self.fail(f'rewrite pattern {pattern!r} is not "<fixed path>(<rest>)"')
        lit = re.sub(r'\\(.)', r'\1', m.group(1))
        names = [r'\$\{%s\}' % m.group(3), r'\$%s\b' % m.group(3)] if m.group(3) else []
        names += [r'\$1\b', r'\$\{1\}'] if not m.group(3) else []
        rm = re.fullmatch(r'([A-Za-z0-9._~/-]*)(?:%s)' % '|'.join(names), replacement) if names else None
        if not rm:
            return self.fail(f'rewrite replacement {replacement!r} is not "<fixed path>${{rest}}"')
        lit2 = rm.group(1)
        current = self.new          # paths starting with self.old currently leave as current + rest
        if lit.startswith(current):
            self.old, self.new = self.old + lit[len(current):], lit2
        elif current.startswith(lit):
            self.new = lit2 + current[len(lit):]
        else:
            self.fail('rewrite does not apply to the matched path')

    def fixed(self, value):
        value = str(value or '')
        if not value.startswith('/') or '{' in value or '$' in value:
            return self.fail(f'SetPath {value!r} uses path variables')
        self.path = value

    def emit(self):
        if self.path is not None: return {'path': self.path}
        if not self.old and not self.new: return None
        if not self.old: return {'replace_prefix': '/', 'with': self.new.rstrip('/') + '/'}
        return {'replace_prefix': self.old, 'with': self.new}


def spring_optional_slash_rewrites(matcher, filters):
    """Split `/shop/?(?<rest>.*)` into the bare path and paths starting with `/shop/`."""
    prefix = matcher.get('segment_prefix')
    # Response header filters do not alter the request path. Leave other filter chains unresolved.
    filters = [(name, args) for name, args in filters if name not in {
        'addresponseheader', 'deduperesponseheader', 'removeresponseheader', 'rewriteresponseheader', 'setresponseheader',
    }]
    if not prefix or len(filters) != 1:
        return ()
    name, args = filters[0]
    if name != 'rewritepath' or len(args) != 2:
        return ()
    pattern, replacement = args
    capture = re.fullmatch(r'\^?(/[A-Za-z0-9_~/-]+)/\?\(\?<([A-Za-z][A-Za-z0-9]*)>\.\*\)\$?', pattern)
    if not capture or capture[1] != prefix:
        return ()
    group = '${' + capture[2] + '}'
    replacement = replacement.replace('$\\{', '${')
    target = re.fullmatch(r'(/(?:[A-Za-z0-9._~/-]*/)?)' + re.escape(group), replacement)
    if not target:
        return ()
    root, descendants = Rewrite(), Rewrite()
    root.fixed(target[1])
    descendants.old, descendants.new = prefix + '/', target[1]
    return ({'exact': prefix}, root), ({'prefix': prefix + '/'}, descendants)


# ---------- targets ----------

def upstream_of(host, port):
    """The address a rule forwards to, for matching a deployment: {host, port?, namespace?}."""
    if not host: return None
    host = str(host).lower()
    out = {'host': host, **({'port': port} if isinstance(port, int) else {})}
    labels = host.split('.')
    if len(labels) >= 3 and labels[2] == 'svc':         # name.namespace.svc[.cluster.local]
        out['namespace'] = labels[1]
    return out


def k8s_upstream(name, port, namespace):
    """A Kubernetes backend: the Service name, its port and namespace."""
    up = upstream_of(name, port if isinstance(port, int) else None)
    if up and isinstance(namespace, str) and namespace: up.setdefault('namespace', namespace)
    return up


def host_of(url):
    if url is not None and not isinstance(url, str):
        url = str(url)          # a bare number in YAML (uri: 8080) is still text to the gateway
    url = placeholder(url)
    if not url: return None, None, '', 'target address is set by an environment variable'
    if '$' in url: return None, None, '', 'target address uses a variable'
    if url.startswith(('lb://', 'lb:ws://', 'lb:wss://')):
        return url.split('://', 1)[1].split('/')[0].split(':')[0], None, '', None
    if url.startswith(('forward:', 'no://')):
        return None, None, '', 'route is handled inside the gateway (forward:/no://)'
    parts = urllib.parse.urlsplit(url if '://' in url else 'http://' + url)
    if not parts.hostname: return None, None, '', f'target {url!r} has no host'
    try: port = parts.port
    except ValueError: port = None
    return parts.hostname, port, parts.path, None


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# ---------- the extractor ----------

class Extractor:
    def __init__(self, files, report=None, repo_label=None, config=None):
        self.source, self.report = files, report or {}
        self.repo_label = repo_label or 'repository'
        exclude = [str(d).strip('/') for d in ((config or {}).get('exclude_dirs') or [])]
        self.exclude = exclude
        self.config = config or {}
        self.declaration = None
        self.rules, self.skipped, self.gateways, self.files = [], [], {}, []
        self.port_services, self.aliases, self.compose = {}, {}, {}
        self.spring = {}   # module dir -> {'name', 'port'}
        self.doc_env = None      # Spring profile of the configuration document being read
        self.declared = {}       # file -> sade-routing.yml gateway entry
        self.catalog = []        # deployment facts: compose services, Kubernetes Services and workloads
        self.kong_plugins = {}   # KongPlugin / KongClusterPlugin name -> plugin name (Ingress konghq.com/plugins)
        self.kong_global = set() # access conditions of KongClusterPlugins labelled global: every Kong Ingress
        self.middlewares = {}    # Traefik Middleware name -> spec (Ingress router.middlewares)

    # files (the source snapshot: repository-relative path -> text)
    def walk(self):
        out = []
        for rel in sorted(self.source):
            parts = rel.split('/')
            if any(d in SKIP_DIRS or (d.startswith('.') and d != '.') for d in parts[:-1]):
                continue
            if any(rel.startswith(e + '/') for e in self.exclude) or '/src/test/' in '/' + rel:
                continue
            out.append(rel)
            if len(out) >= MAX_FILES * 20: break
        return out

    def read(self, rel):
        text = self.source.get(rel)
        return text if text is not None and len(text) <= MAX_BYTES else None

    def skip(self, kind, rel, line, reason, text=''):
        self.skipped.append({'kind': kind, 'file': rel, 'line': line, 'reason': reason, **({'text': str(text)[:200]} if text else {})})

    def service_for_dir(self, rel_dir):
        rel_dir = rel_dir.strip('/')
        found = {o['service'] for o in self.report.get('operations', [])
                 if rel_dir in ('', '.') or str(o.get('file') or (o.get('source') or {}).get('file') or '').startswith(rel_dir + '/')}
        return found.pop() if len(found) == 1 else None

    def gateway_name(self, rel, kind, own=None):
        if own: return own
        for service, info in self.compose.items():
            if any(rel == m or rel.startswith(m.rstrip('/') + '/') for m in info['mounts']):
                return service
        built = [(len(info['context']), service) for service, info in self.compose.items()
                 if info.get('context') not in (None, '.', '') and rel.startswith(info['context'] + '/')]
        if built:          # copied into the image of the compose service built from this folder
            return max(built)[1]
        for part in reversed(PurePosixPath(rel).parent.parts):
            if part.lower() not in GENERIC_DIRS and part.lower() not in ENV_WORDS:
                return part
        return kind if kind != 'spring-cloud-gateway' else self.repo_label

    def target(self, host, port, rel, line, kind, text):
        if host is None: return None
        if host.lower() in LOCAL_HOSTS:
            service = self.port_services.get(port)
            if not service:
                self.skip(kind, rel, line, f'target {host}:{port} is this machine; no service in this repository uses port {port}', text)
            return service or False
        if is_ip(host):
            self.skip(kind, rel, line, f'target is an IP address ({host}); the service behind it is not known', text)
            return False
        return host.split('.')[0] if host.endswith(('.svc.cluster.local', '.svc', '.cluster.local')) else host

    def add(self, kind, gateway, rel, line, matcher, target, rewrite, methods=None, passthrough=True, route_id=None, where=None,
            shadowed=None, conditions=()):
        declared = self.declared.get(rel) or {}
        gateway = declared.get('name') or gateway
        rule = {'from_service': gateway[:100], 'match': dict(matcher), 'target_service': target[:100] if target else None}
        if methods:
            methods = sorted({str(m).upper() for m in methods} & METHODS)
            if methods: rule['match']['methods'] = methods
        conditions = sorted({str(c).lower() for c in conditions} - NOT_ACCESS_CONDITIONS)
        if conditions:
            rule['conditions'] = conditions  # who or what the rule takes beyond path/method/host, not modelled
        out = rewrite.emit() if rewrite else None
        if out: rule['rewrite'] = out
        rule['payload_passthrough'] = bool(passthrough)
        if shadowed:
            rule['shadowed'] = shadowed      # longer paths the gateway answers itself (nginx return / try_files)
        evidence = {'file': rel, 'line': line, 'kind': kind, **({'route_id': str(route_id)[:100]} if route_id else {}), **(where or {})}
        env = declared.get('env') or self.doc_env or env_of_path(rel)
        if env:
            evidence['env'] = str(env).lower()
            evidence['stage'] = stage_of(evidence['env'])
        if declared.get('role'):
            evidence['entry_role'] = declared['role']
        rule['evidence'] = [evidence]
        self.rules.append(rule)
        g = self.gateways.setdefault((gateway, kind), {'name': gateway, 'kind': kind, 'files': [], 'rules': 0})
        for key in ('role', 'hosts'):
            if declared.get(key): g[key] = declared[key]
        g['rules'] += 1
        if rel not in g['files']: g['files'].append(rel)

    # ----- context: Spring modules, docker compose -----
    def collect_context(self, files):
        for rel in sorted(files, key=lambda r: (re.search(r'/(application|bootstrap)-[^/]*$', '/' + r) is not None, r)):
            name = rel.rsplit('/', 1)[-1]
            if re.fullmatch(r'(application|bootstrap)(-[\w.-]+)?\.(ya?ml|properties)', name) and '/src/main/resources/' in '/' + rel:
                module = ('/' + rel).split('/src/main/resources/')[0].strip('/') or '.'
                for flat in self.spring_docs(rel):
                    info = self.spring.setdefault(module, {})
                    _, app = lookup(flat, 'spring.application.name')
                    _, port = lookup(flat, 'server.port')
                    if isinstance(placeholder(app), str): info.setdefault('name', placeholder(app))
                    port = placeholder(port) if isinstance(port, str) else port
                    if str(port or '').isdigit(): info.setdefault('port', int(port))
            elif re.fullmatch(r'(docker-)?compose([.-][\w.-]+)?\.ya?ml', name):
                self.read_compose(rel)
            elif name.lower().endswith(('.yml', '.yaml')):
                self.access_objects(rel)
        for module, info in self.spring.items():
            service = info.get('name') if any(o['service'] == info.get('name') for o in self.report.get('operations', [])) \
                else self.service_for_dir('' if module == '.' else module)
            if service and info.get('port'): self.port_services.setdefault(info['port'], service)

    def access_objects(self, rel):
        """KongPlugin and Traefik Middleware objects: an Ingress names them in an annotation, in any file."""
        text = self.read(rel)
        if not text or '{{' in text or not re.search(r'^kind:\s*(KongPlugin|KongClusterPlugin|Middleware)\b', text, re.M):
            return
        try:
            docs = load_yaml_docs(text)
        except Exception:
            return
        for doc in docs:
            if not isinstance(doc, dict): continue
            meta = doc.get('metadata') or {}
            name, ns = str(meta.get('name') or ''), str(meta.get('namespace') or '')
            if not name: continue
            if doc.get('kind') in ('KongPlugin', 'KongClusterPlugin') and doc.get('disabled') is not True:
                self.kong_plugins[name] = str(doc.get('plugin') or '')
                if doc['kind'] == 'KongClusterPlugin' and str((meta.get('labels') or {}).get('global')).lower() == 'true'                         and self.kong_plugins[name] in KONG_ACCESS_PLUGINS:
                    self.kong_global.add(KONG_ACCESS_PLUGINS[self.kong_plugins[name]])
            elif doc.get('kind') == 'Middleware' and 'traefik' in str(doc.get('apiVersion') or ''):
                for key in {name, f'{ns}-{name}' if ns else name}:
                    self.middlewares[key] = doc.get('spec') or {}

    def ingress_conditions(self, annotations):
        """Access limits an Ingress sets in annotations: client address ranges, canary by header/cookie,
        allow/deny in an nginx snippet, Kong plugins, Traefik middlewares. One the scan cannot resolve is kept
        too, since it may limit who gets through."""
        found = set()
        if any(str(annotations.get(k) or '').strip() for k in INGRESS_SOURCE_RANGES):
            found.add('remoteaddr')
        if any(re.search(r'(^|[;{\s])(allow|deny)\s+\S', str(annotations.get(k) or '')) for k in INGRESS_SNIPPETS):
            found.add('remoteaddr')
        if str(annotations.get('nginx.ingress.kubernetes.io/canary') or '').lower() == 'true':
            if annotations.get('nginx.ingress.kubernetes.io/canary-by-header'): found.add('header')
            if annotations.get('nginx.ingress.kubernetes.io/canary-by-cookie'): found.add('cookie')
        for ref in re.split(r'[,\s]+', str(annotations.get('konghq.com/plugins') or '')):
            if not ref: continue
            plugin = self.kong_plugins.get(ref)
            if plugin is None: found.add('kong-plugin')          # named, not in the scan: what it does is not known
            elif plugin in KONG_ACCESS_PLUGINS: found.add(KONG_ACCESS_PLUGINS[plugin])
        for ref in re.split(r'[,\s]+', str(annotations.get('traefik.ingress.kubernetes.io/router.middlewares') or '')):
            ref = ref.split('@')[0]
            if not ref: continue
            spec = self.middlewares.get(ref)
            if spec is None: found.add('traefik-middleware')
            elif spec.get('ipWhiteList') or spec.get('ipAllowList'): found.add('remoteaddr')
        return found

    def read_compose(self, rel):
        text = self.read(rel)
        try: docs = load_yaml_docs(text) if text else []
        except Exception: return
        base = PurePosixPath(rel).parent
        unnamed = []     # (catalog row, compose name, image) of a container no build context names a service for
        for doc in docs:
            services = doc.get('services') if isinstance(doc, dict) else None
            if not isinstance(services, dict): continue
            for name, svc in services.items():
                if not isinstance(svc, dict): continue
                build = svc.get('build')
                context = build.get('context') if isinstance(build, dict) else build
                mounts = []
                for volume in svc.get('volumes') or []:
                    source = volume.get('source') if isinstance(volume, dict) else str(volume).split(':')[0]
                    if isinstance(source, str) and source.startswith('.'):
                        mounts.append(os.path.normpath(str(base / source)).replace(os.sep, '/').lstrip('./') or '.')
                entry = self.compose.setdefault(name, {'mounts': [], 'names': set()})
                entry['mounts'] += [m for m in mounts if m != '.']
                declared_env = svc.get('environment')
                if isinstance(declared_env, list):
                    declared_env = dict(str(e).split('=', 1) for e in declared_env if '=' in str(e))
                if isinstance(declared_env, dict):    # the container's own values (envsubst templates read them)
                    entry.setdefault('env', {}).update({str(k): str(v) for k, v in declared_env.items()
                                                        if v is not None and '$' not in str(v)})
                for volume in svc.get('volumes') or []:
                    if isinstance(volume, dict):
                        source, target = volume.get('source'), volume.get('target')
                    else:
                        parts = str(volume).split(':')
                        source, target = parts[0], parts[1] if len(parts) > 1 else None
                    if isinstance(source, str) and source.startswith('.') and isinstance(target, str) and target.startswith('/'):
                        entry.setdefault('volumes', []).append((repo_path(base, source), target))
                if isinstance(context, str) and not context.startswith(('http', 'git')):
                    entry['context'] = repo_path(base, context)
                    dockerfile = build.get('dockerfile') if isinstance(build, dict) else None
                    entry['dockerfile'] = repo_path(PurePosixPath(entry['context']), dockerfile or 'Dockerfile')
                published = []
                for port in svc.get('ports') or []:
                    if isinstance(port, dict):
                        published.append((str(port.get('host_ip') or ''), str(port.get('published') or port.get('target') or '')))
                    else:
                        parts = compose_defaults(str(port)).split('/')[0].split(':')
                        published.append((parts[0] if len(parts) == 3 else '', parts[-2] if len(parts) > 1 else parts[0]))
                public = [p for ip, p in published if ip not in LOCAL_HOSTS - {'0.0.0.0'}]
                cat = {'kind': 'compose', 'name': str(name), 'service': None, 'ports': [p for _, p in published],
                       'exposure': 'public' if public else 'internal', 'file': rel, 'line': getattr(svc, 'line', 1)}
                self.catalog.append(cat)
                entry['names'] |= {str(x) for x in (svc.get('container_name'), svc.get('hostname')) if x}
                if isinstance(context, str) and not context.startswith(('http', 'git')):
                    ctx = os.path.normpath(str(base / context)).replace(os.sep, '/')
                    environment = svc.get('environment')
                    if isinstance(environment, list):
                        passthrough = {str(e).split('=', 1)[0] for e in environment if '=' not in str(e)}
                        environment = dict(str(e).split('=', 1) for e in environment if '=' in str(e))
                    else:
                        passthrough = set()
                    if isinstance(environment, dict):
                        passthrough |= {str(k) for k, v in environment.items() if v is None or '$' in str(v)}
                        self.__dict__.setdefault('compose_env', {}).setdefault(ctx or '.', {}).update(
                            {str(k): str(v) for k, v in environment.items() if v is not None and '$' not in str(v)})
                    service = None
                    dockerfile = build.get('dockerfile') if isinstance(build, dict) else None
                    if isinstance(dockerfile, str) and '/' in dockerfile.strip('./'):
                        # context: . with dockerfile: services/wallet/Dockerfile -> the wallet service's folder
                        folder = os.path.normpath(str(PurePosixPath(ctx) / dockerfile)).replace(os.sep, '/').rsplit('/', 1)[0]
                        folder_service = self.service_for_dir(folder)
                        if folder_service and folder_service != self.service_for_dir('' if ctx in ('.', '') else ctx):
                            service = folder_service
                    args = build.get('args') if isinstance(build, dict) else None
                    if not service and isinstance(args, (dict, list)):
                        # one Dockerfile for a folder of services: context ./services, args SERVICE=order
                        values = args.values() if isinstance(args, dict) else [str(a).split('=', 1)[-1] for a in args]
                        found = {self.service_for_dir(str(PurePosixPath(ctx) / str(v)).lstrip('./'))
                                 for v in values if isinstance(v, (str, int)) and str(v) and '/' not in str(v)
                                 and '$' not in str(v)} - {None}
                        service = found.pop() if len(found) == 1 else None
                    service = service or self.service_for_dir('' if ctx in ('.', '') else ctx)
                    if service and passthrough:
                        self.__dict__.setdefault('compose_passthrough_by_service', {}).setdefault(service, set()).update(passthrough)
                    if service and isinstance(environment, dict):
                        # env per service (several compose services may share one build context)
                        declared = {str(k): str(v) for k, v in environment.items() if v is not None and '$' not in str(v)}
                        self.__dict__.setdefault('compose_env_by_service', {}).setdefault(service, []).append(declared)
                        self.__dict__.setdefault('compose_env_sources', {}).setdefault(service, []).append((rel, declared))
                    if service:
                        cat['service'] = service
                        for alias in {name} | entry['names']:
                            if alias != service: self.aliases.setdefault(service, set()).add(alias)
                        for port in svc.get('ports') or []:
                            host_port = str(port.get('published', '') if isinstance(port, dict) else port).rsplit(':', 1)
                            if len(host_port) == 2 and host_port[0].split(':')[-1].isdigit():
                                self.port_services.setdefault(int(host_port[0].split(':')[-1]), service)
                        if isinstance(svc.get('image'), str):
                            self.__dict__.setdefault('image_services', {}).setdefault(svc['image'], set()).add(service)
                if not cat['service'] and isinstance(svc.get('image'), str):
                    unnamed.append((cat, str(name), entry['names'], svc['image']))
        # a second container of the same image (product-service-2 runs the image product-service-1 builds)
        for cat, name, names, image in unnamed:
            built = self.__dict__.get('image_services', {}).get(image) or set()
            if len(built) == 1:
                service = next(iter(built))
                cat['service'] = service
                for alias in {name} | names:
                    if alias != service: self.aliases.setdefault(service, set()).add(alias)

    def service_of_host(self, host):
        """The code service a host name means: its own name or a Compose name, container_name or hostname."""
        owners = {service for service, names in self.aliases.items() if host in names}
        labels = {o['service'] for o in self.report.get('operations', [])}
        if host in labels:
            return host
        return owners.pop() if len(owners) == 1 else None

    def config_server_file(self, rel):
        """Spring gateway/Zuul routes outside application*.yml: Spring Cloud Config repositories and config-server folders."""
        if '/src/test/' in '/' + rel: return False
        text = self.read(rel)
        if not text or re.search(r'^\s*_format_version\s*:|^kind:\s*\w', text, re.M): return False
        if rel.endswith('.properties'):
            return bool(re.search(r'^\s*(spring\.cloud\.gateway(\.server\.\w+)?\.routes|zuul\.routes)\b', text, re.M))
        return bool(re.search(r'^\s*(gateway|cloud\.gateway)\s*:', text, re.M) and re.search(r'^\s*predicates\s*:', text, re.M)) \
            or bool(re.search(r'^zuul\s*:', text, re.M) and re.search(r'^\s+routes\s*:', text, re.M))

    def config_application(self, rel):
        path = PurePosixPath(rel)
        stem = path.stem
        siblings = {PurePosixPath(f).stem for f in self.files if PurePosixPath(f).parent == path.parent}
        parts = stem.split('-')
        for n in range(len(parts) - 1, 0, -1):
            if '-'.join(parts[:n]) in siblings:
                return '-'.join(parts[:n])
        return stem

    def spring_docs(self, rel):
        text = self.read(rel)
        if text is None: return []
        try:
            docs = [properties_tree(text)] if rel.endswith('.properties') else load_yaml_docs(text)
        except Exception as exc:
            if 'gateway' in text or 'zuul' in text:
                self.skip('spring', rel, 1, f'file could not be read as YAML ({type(exc).__name__})')
            return []
        return [flatten(d) for d in docs if isinstance(d, dict)]

    # ----- Spring Cloud Gateway / Zuul (configuration) -----
    def spring_config(self, rel, config_server=False):
        module = ('/' + rel).split('/src/main/resources/')[0].strip('/') if '/src/main/resources/' in '/' + rel else str(PurePosixPath(rel).parent)
        module = module or '.'
        own = (self.spring.get(module) or {}).get('name')
        if config_server:
            # Spring Cloud Config file: named <application>[-<profile>].yml after the application it configures.
            own = self.config_application(rel)
        gateway = self.gateway_name(rel, 'spring-cloud-gateway', own or (PurePosixPath(module).name if module != '.' else None))
        for flat in self.spring_docs(rel):
            _, profile = lookup(flat, 'spring.config.activate.on-profile', 'spring.profiles')
            # every profile the document is written for (dev,prod / prod | staging / !dev), not only the first
            if isinstance(profile, (list, tuple)):
                profile = ','.join(str(item) for item in profile)
            self.doc_env = re.sub(r'\s+', '', str(profile)) if isinstance(profile, (str, int)) and str(profile).strip() else None
            if config_server:
                _, app = lookup(flat, 'spring.application.name')
                if isinstance(placeholder(app), str): gateway = placeholder(app)
            key, routes = lookup(flat, 'spring.cloud.gateway.routes', 'spring.cloud.gateway.server.webflux.routes',
                                 'spring.cloud.gateway.server.webmvc.routes', 'spring.cloud.gateway.mvc.routes')
            if isinstance(routes, list):
                _, defaults = lookup(flat, key.rsplit('.', 1)[0] + '.default-filters')
                ordered = sorted(enumerate(routes), key=lambda ir: (int(ir[1].get('order', 0)) if isinstance(ir[1], dict) and str(ir[1].get('order', 0)).lstrip('-').isdigit() else 0, ir[0]))
                for index, route in ordered:
                    line = routes.lines[index] if index < len(routes.lines) else routes.line
                    if isinstance(route, dict):
                        self.scg_route(rel, line, gateway, route, defaults if isinstance(defaults, list) else [])
            self.zuul(rel, flat, gateway)
        self.doc_env = None

    def scg_route(self, rel, line, gateway, route, defaults):
        kind = 'spring-cloud-gateway'
        rid = route.get('id')
        paths, methods, hosts, other = [], [], [], []
        for pred in route.get('predicates') or []:
            name, args = self.scg_args(pred)
            if name == 'path': paths += args
            elif name == 'method': methods += args
            elif name == 'host': hosts += args
            elif name: other.append(name)
        if not paths:
            return self.skip(kind, rel, line, 'route has no Path predicate' + (f' (only {", ".join(other)})' if other else ''), rid)
        host, port, _, problem = host_of(route.get('uri'))
        if problem: return self.skip(kind, rel, line, problem, rid)
        target = self.target(host, port, rel, line, kind, rid)
        if target is False: return
        filters = [self.scg_args(f) for f in list(defaults) + list(route.get('filters') or [])]
        self.emit_paths(kind, rel, line, gateway, paths, target, filters, methods, rid, other, hosts)

    def emit_paths(self, kind, rel, line, gateway, paths, target, filters, methods, rid, other=(), hosts=()):
        if other:
            self.skip(kind, rel, line, 'also restricted by ' + ', '.join(sorted(set(other))) + ' (not modelled; rule kept for the path)', rid)
        passthrough = not any(name in BODY_FILTERS for name, _ in filters)
        for pattern in paths:
            matcher, reason = ant_matcher(pattern)
            if not matcher:
                self.skip(kind, rel, line, f'path {pattern!r}: {reason}', rid)
                continue
            variants = spring_optional_slash_rewrites(matcher, filters)
            if not variants:
                rewrite = Rewrite()
                for name, args in filters:
                    if name == 'stripprefix': rewrite.strip(args[0] if args else 1, match_base(matcher))
                    elif name == 'prefixpath': rewrite.prefix(args[0] if args else '')
                    elif name == 'rewritepath':
                        if len(args) < 2: rewrite.fail('RewritePath needs a pattern and a replacement')
                        else: rewrite.regex(args[0], args[1])
                    elif name == 'setpath': rewrite.fixed(args[0] if args else '')
                if rewrite.problem:
                    self.skip(kind, rel, line, f'path {pattern!r}: {rewrite.problem}', rid)
                    continue
                variants = ((matcher, rewrite),)
            for route_match, route_rewrite in variants:
                for host in hosts or [None]:
                    self.add(kind, gateway, rel, line, route_match, target, route_rewrite, methods, passthrough, rid,
                             entry_of_host(host) if host else None, conditions=other)

    @staticmethod
    def scg_args(item):
        """'StripPrefix=1' / {name: StripPrefix, args: {parts: 1}} -> ('stripprefix', ['1'])."""
        if isinstance(item, str):
            name, _, rest = item.partition('=')
            if norm(name) == 'rewritepath':
                pattern, _, replacement = rest.rpartition(',')
                return 'rewritepath', [pattern.strip(), replacement.strip()]
            return norm(name), [a.strip() for a in rest.split(',') if a.strip()]
        if isinstance(item, dict):
            name = norm(item.get('name', ''))
            args = item.get('args') or {}
            if name == 'rewritepath' and isinstance(args, dict) and {'regexp', 'replacement'} <= args.keys():
                return name, [str(args['regexp']).strip(), str(args['replacement']).strip()]
            values = []
            if isinstance(args, dict):
                for v in args.values():
                    values += [str(x) for x in v] if isinstance(v, list) else [str(v)]
            elif isinstance(args, list):
                values = [str(x) for x in args]
            elif args:
                values = [str(args)]
            return name, values
        return '', []

    def zuul(self, rel, flat, gateway):
        kind = 'zuul'
        routes = {}
        for key, value in flat.items():
            parts = key.split('.')
            if len(parts) >= 3 and norm(parts[0]) == 'zuul' and norm(parts[1]) == 'routes':
                entry = routes.setdefault(parts[2], {'line': getattr(value, 'line', 0)})
                if len(parts) == 3 and isinstance(value, str): entry['path'] = value
                elif len(parts) == 4: entry[norm(parts[3])] = value
        if not routes: return
        _, prefix = lookup(flat, 'zuul.prefix')
        _, global_strip = lookup(flat, 'zuul.strip-prefix')
        prefix = str(placeholder(prefix) or '').rstrip('/')
        global_strip = str(global_strip).lower() != 'false'
        routes_line = getattr(lookup(flat, 'zuul.routes')[1], 'line', 1) or 1
        for name, r in routes.items():
            line = getattr(lookup(flat, 'zuul.routes.' + name)[1], 'line', 0) or routes_line
            path = placeholder(r.get('path')) or f'/{name}/**'
            matcher, reason = ant_matcher(prefix + '/' + str(path).lstrip('/'))
            if not matcher:
                self.skip(kind, rel, line, f'path {path!r}: {reason}', name)
                continue
            if r.get('url'):
                host, port, _, problem = host_of(r['url'])
                if problem:
                    self.skip(kind, rel, line, problem, name)
                    continue
                target = self.target(host, port, rel, line, kind, name)
                if target is False: continue
            else:
                target = placeholder(r.get('serviceid')) or name
            route_strip = str(r.get('stripprefix', 'true')).lower() != 'false'
            rewrite = Rewrite()
            base = match_base(matcher)
            route_base = base[len(prefix):] if prefix and base.startswith(prefix) else base
            if prefix and global_strip:
                rewrite.old = prefix
            if route_strip and (global_strip or not prefix):
                lead = literal_segments(route_base)
                if lead is None or not str(path).rstrip('/').endswith('/**'):
                    self.skip(kind, rel, line, f'path {path!r}: strip-prefix removes a part that is not fixed text', name)
                    continue
                rewrite.old = (rewrite.old + route_base).rstrip('/') if route_base != '/' else rewrite.old
            elif route_strip and prefix:
                self.skip(kind, rel, line, 'zuul.strip-prefix=false with a route strip-prefix is not modelled', name)
                continue
            self.add(kind, gateway, rel, line, matcher, target, rewrite, None, True, name)

    # ----- Spring Cloud Gateway (Java / Kotlin RouteLocatorBuilder) -----
    def scg_code(self, rel, text):
        kind = 'spring-cloud-gateway'
        module = ('/' + rel).split('/src/main/')[0].strip('/') or '.'
        own = (self.spring.get(module) or {}).get('name')
        gateway = self.gateway_name(rel, kind, own or (PurePosixPath(module).name if module != '.' else None))
        if rel.endswith('.kt'):
            return self.scg_kotlin_code(rel, text, kind, gateway)
        starts = [m.start() for m in re.finditer(r'\.route\s*\(', text)]
        for i, start in enumerate(starts):
            end = starts[i + 1] if i + 1 < len(starts) else len(text)
            build = text.find('.build()', start, end)
            chunk = text[start:build if build > 0 else end]
            line = text.count('\n', 0, start) + 1
            rid = (re.match(r'\.route\s*\(\s*(?:id\s*=\s*)?"([^"]*)"', chunk) or [None, None])[1]
            strings = lambda call: [self.java_string(x) for x in re.findall(r'"((?:[^"\\]|\\.)*)"', call)]
            calls = lambda *names: [(n.lower(), a) for n, a in java_calls(chunk) if n in names]
            paths = [p for _, a in calls('path') for p in strings(a)]
            uris = [strings(a) for _, a in calls('uri')]
            if not paths:
                self.skip(kind, rel, line, 'route has no .path(...) predicate with fixed text', rid)
                continue
            if not uris or len(uris[0]) != 1 or not re.fullmatch(r'\s*"(?:[^"\\]|\\.)*"\s*', calls('uri')[0][1]):
                self.skip(kind, rel, line, 'route target (.uri) is not a fixed string', rid)
                continue
            methods = [m for _, a in calls('method') for m in re.findall(r'HttpMethod\.([A-Z]+)', a)]
            methods += [x.upper() for _, a in calls('method') for x in strings(a)]
            hosts = [h for _, a in calls('host') for h in strings(a)]
            other = sorted({n for n, _ in calls('header', 'query', 'cookie', 'remoteAddr', 'weight')})
            filters = [(n, strings(a) or [x.strip() for x in a.split(',') if x.strip()])
                       for n, a in calls('stripPrefix', 'prefixPath', 'rewritePath', 'setPath', 'modifyRequestBody', 'modifyResponseBody')]
            host, port, _, problem = host_of(uris[0][0])
            if problem:
                self.skip(kind, rel, line, problem, rid)
                continue
            target = self.target(host, port, rel, line, kind, rid)
            if target is False: continue
            self.emit_paths(kind, rel, line, gateway, paths, target, filters, methods, rid, other, hosts)

    def scg_kotlin_code(self, rel, content, kind, gateway):
        """Read Spring Cloud Gateway Kotlin route lambdas from Kotlin call nodes."""
        from sade_code_worker.scan.spring_boot.kotlin_native import _PARSER, _repair, calls, child, text, walk

        source = _repair(content.encode('utf-8'))
        root = _PARSER.parse(source).root_node

        def values(call):
            return [text(arg, source) for arg in call.arguments]

        def strings(call):
            return [self.java_string(value[1:-1]) for value in values(call)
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
                self.skip(kind, rel, line, 'route has no .path(...) predicate with fixed text', rid)
                continue
            if len(uris) != 1 or len(uris[0]) != 1:
                self.skip(kind, rel, line, 'route target (.uri) is not a fixed string', rid)
                continue
            methods = [value.rsplit('.', 1)[-1].upper() for call in statements if call.name == 'method'
                       for value in values(call) if value.rsplit('.', 1)[-1].upper() in METHODS]
            hosts = [host for call in statements if call.name == 'host' for host in strings(call)]
            other = sorted({call.name.lower() for call in statements
                            if call.name in {'header', 'query', 'cookie', 'remoteAddr', 'weight'}})
            filter_names = {'stripPrefix', 'prefixPath', 'rewritePath', 'setPath',
                            'modifyRequestBody', 'modifyResponseBody'}
            filters = [(call.name, strings(call) or values(call)) for call in statements if call.name in filter_names]
            host, port, _, problem = host_of(uris[0][0])
            if problem:
                self.skip(kind, rel, line, problem, rid)
                continue
            target = self.target(host, port, rel, line, kind, rid)
            if target is not False:
                self.emit_paths(kind, rel, line, gateway, paths, target, filters, methods, rid, other, hosts)

    @staticmethod
    def java_string(s):
        return re.sub(r'\\(.)', r'\1', s)

    # ----- nginx -----
    def env_substitute(self, text, rel):
        """proxy_pass http://${CATALOGUE_HOST}:8080/ in a template filled by envsubst at start: the value from the
        image's Dockerfile ENV (this folder or a parent) or the compose service built from that folder."""
        env = dict(self.env_for_dir(str(PurePosixPath(rel).parent)))
        for info in self.compose.values():
            # the compose service that mounts the file, or builds the image it is copied into, runs envsubst with its env
            holds = any(rel == m or rel.startswith(m.rstrip('/') + '/') for m in info['mounts']) or (
                info.get('context') not in (None, '.', '') and rel.startswith(info['context'] + '/'))
            if holds:
                env.update(info.get('env') or {})
        return re.sub(r'\$\{([A-Z_][A-Z0-9_]*)\}', lambda m: env.get(m.group(1), m.group(0)), text)

    def env_for_dir(self, folder):
        cache = self.__dict__.setdefault('_env_cache', {})
        if folder in cache:
            return cache[folder]
        env = {}
        dirs = [folder] + [str(p) for p in PurePosixPath(folder).parents]
        for d in reversed(dirs):          # the nearest folder wins
            d = '' if d in ('.', '') else d
            text = self.read(f'{d}/Dockerfile' if d else 'Dockerfile')
            if text:
                env.update(dockerfile_env(text))
            env.update(self.__dict__.get('compose_env', {}).get(d or '.', {}))
        cache[folder] = env
        return env

    def container_paths(self):
        """[(container path, repository path, build context)]: what Dockerfile COPY/ADD (into absolute paths) and compose
        volumes put where inside a container, so a path written in a configuration (include /etc/nginx/x/*.conf) can be
        read back from the repository."""
        cached = self.__dict__.get('_container_paths')
        if cached is not None:
            return cached
        pairs, contexts = [], {}
        for info in self.compose.values():
            for source, target in info.get('volumes') or []:
                pairs.append((target.rstrip('/') or '/', source, source))
            if info.get('context') and info.get('dockerfile'):
                contexts[info['dockerfile']] = info['context']
        for rel in self.files:
            name = rel.rsplit('/', 1)[-1].lower()
            if not (name == 'dockerfile' or name.startswith('dockerfile.') or name.endswith('.dockerfile')):
                continue
            text = self.read(rel) or ''
            context = contexts.get(rel, str(PurePosixPath(rel).parent))
            for match in re.finditer(r'^\s*(?:COPY|ADD)\s+(.+)$', re.sub(r'\\\r?\n', ' ', text), re.M | re.I):
                body = match.group(1).strip()
                if body.startswith('['):
                    try: tokens = [str(t) for t in json.loads(body)]
                    except ValueError: continue
                else:
                    tokens = body.split()
                if any(t.startswith('--from') for t in tokens):
                    continue            # from another build stage or image, not from the repository
                tokens = [t for t in tokens if not t.startswith('--')]
                if len(tokens) < 2 or not tokens[-1].startswith('/'):
                    continue
                sources, target = tokens[:-1], tokens[-1]
                for source in sources:
                    if any(c in source for c in '*?[') or '://' in source:
                        continue
                    repo = repo_path(PurePosixPath(context), source)
                    folder = source.endswith('/') or any(f.startswith(repo + '/') for f in self.source)
                    if folder:
                        pairs.append((target.rstrip('/') or '/', repo, context))
                    elif target.endswith('/') or len(sources) > 1:
                        pairs.append((target.rstrip('/') + '/' + source.rstrip('/').rsplit('/', 1)[-1], repo, context))
                    else:
                        pairs.append((target, repo, context))
        self.__dict__['_container_paths'] = pairs
        return pairs

    def repo_of(self, path, owner):
        """A container path -> the repository path (pattern) it comes from; the image holding `owner` first."""
        hits = []
        for target, repo, context in self.container_paths():
            if path == target or path.startswith(target.rstrip('/') + '/'):
                near = (owner == context or owner.startswith(context.rstrip('/') + '/')) if context not in ('', '.') else True
                hits.append((near, len(target), repo if path == target else repo + path[len(target.rstrip('/')):]))
        return max(hits)[2] if hits else None

    def container_of(self, rel):
        for target, repo, _ in self.container_paths():
            if rel == repo:
                return target
            if rel.startswith(repo + '/'):
                return target.rstrip('/') + rel[len(repo):]
        return None

    def nginx_include(self, arg, owner):
        """Repository files an nginx include names: absolute paths through the container paths, relative ones from the
        nginx prefix (/etc/nginx) or the including file's folder; glob patterns match several files."""
        candidates = [self.repo_of(arg, owner)] if arg.startswith('/') else [
            self.repo_of('/etc/nginx/' + arg, owner), repo_path(PurePosixPath(owner).parent, arg)]
        for pattern in candidates:
            if not pattern:
                continue
            if any(c in pattern for c in '*?['):
                found = sorted(f for f in self.source if fnmatch.fnmatchcase(f, pattern))
            else:
                found = [pattern] if pattern in self.source else []
            if found:
                return found
        return []

    def nginx_expand(self, block, owner, depth=0, stack=()):
        """Directives with every include replaced by the included file's directives (each keeps its own file)."""
        out = []
        for d in block:
            d = {**d, 'file': d.get('file') or owner}
            if d['name'] == 'include' and d['args'] and d['block'] is None:
                spliced = False
                for rel in (self.nginx_include(str(d['args'][0]), d['file']) if depth < 8 else []):
                    text = self.read(rel)
                    if rel in stack or text is None:
                        continue
                    try: tree = nginx_parse(text)
                    except ValueError: continue
                    out.extend(self.nginx_expand(tree, rel, depth + 1, stack + (rel,)))
                    spliced = True
                if not spliced:
                    out.append({**d, 'unresolved': True})
                continue
            if d['block'] is not None:
                d['block'] = self.nginx_expand(d['block'], d['file'], depth, stack)
            out.append(d)
        return out

    def nginx(self, rel, text):
        kind = 'nginx'
        try: tree = self.nginx_expand(nginx_parse(text), rel, stack=(rel,))
        except ValueError as exc:
            return self.skip(kind, rel, 1, f'configuration could not be parsed ({exc})')
        gateway = self.gateway_name(rel, kind)
        upstreams = {}
        def collect(block):
            for d in block:
                if d['name'] == 'upstream' and d['args'] and d['block'] is not None:
                    upstreams[d['args'][0]] = [host_of(s['args'][0])[:2] for s in d['block'] if s['name'] == 'server' and s['args']]
                if d['block']: collect(d['block'])
        collect(tree)

        def literal_sets(block, inherited):
            # set $name "constant": the value every request of this scope gets (rewrite module, no variables in it)
            values = dict(inherited)
            for d in block:
                if d['name'] == 'set' and len(d['args']) == 2 and str(d['args'][0]).startswith('$'):
                    value = str(d['args'][1])
                    if '$' in value:
                        values.pop(str(d['args'][0])[1:], None)
                    else:
                        values[str(d['args'][0])[1:]] = value
            return values
        found = []

        access_context = {}
        server_ids = set()

        def access_rules(block):
            return [d for d in block if d['name'] in ('allow', 'deny', 'auth_request', 'auth_basic',
                    'limit_except', 'if', 'satisfy', 'internal', 'return') or d.get('unresolved')]

        def walk(block, hosts=(), listen=None, server=None, sets=None, unresolved=(), restrictions=()):
            sets = literal_sets(block, sets or {})
            restrictions = (*restrictions, *access_rules(block))
            for d in block:
                nested_hosts, nested_listen, nested_server, nested_unresolved = hosts, listen, server, unresolved
                if d['name'] == 'server' and d['block'] is not None:
                    server_ids.add(id(d))
                    names = [self.env_substitute(str(arg), d['file']) if '${' in str(arg) else str(arg)
                             for child in d['block'] if child['name'] == 'server_name' for arg in child['args']
                             if arg and arg != '_']
                    # a name envsubst fills from a variable the scan cannot read: the host stays unknown, the paths count
                    nested_hosts = tuple(name.lower() for name in names if '${' not in name)
                    nested_unresolved = tuple(name for name in names if '${' in name)
                    args = [child['args'] for child in d['block'] if child['name'] == 'listen' and child['args']]
                    ports = sorted({int(p) for a in args for p in [str(a[0]).rsplit(':', 1)[-1]] if p.isdigit()})
                    nested_listen = {'listen': ports, 'tls': any('ssl' in a or str(a[0]).rsplit(':', 1)[-1] == '443' for a in args)} if args else None
                    nested_server = d
                if d['name'] == 'location' and d['block'] is not None:
                    access_context[id(d)] = [*restrictions, *access_rules(d['block'])]
                    for host in nested_hosts or (() if nested_unresolved else (None,)):
                        found.append((d, host, nested_listen, nested_server, sets, ()))
                    for unresolved_host in nested_unresolved:
                        found.append((d, None, nested_listen, nested_server, sets, (unresolved_host,)))
                if d['block'] and d['name'] != 'upstream':
                    walk(d['block'], nested_hosts, nested_listen, nested_server, sets, nested_unresolved, restrictions)
        walk(tree)

        def location_of(loc):
            args = loc['args']
            return (args[0], args[1]) if len(args) == 2 else ('', args[0] if args else '')
        # locations that answer themselves (return, try_files, a static root): a request for their path never reaches
        # the proxy_pass of a shorter prefix location of the same server
        answering = {}
        regex_servers = set()
        blocked_hosts = []
        forwarding_servers = set()
        for loc, name, _, server, _, unresolved_hosts in found:
            forwarded = any(d['name'] in ('proxy_pass', 'fastcgi_pass', 'uwsgi_pass', 'grpc_pass', 'scgi_pass')
                            for d in loc['block'])
            if forwarded:
                forwarding_servers.add(id(server))
            modifier, path = location_of(loc)
            if modifier in ('~', '~*'):
                regex_servers.add(id(server))
            if modifier in ('', '^~', '=') and path.startswith('/'):
                entry = {'exact': path} if modifier == '=' else {'prefix': path}
                returns = [d for d in loc['block'] if d['name'] == 'return']
                if returns and returns[0]['args'] and str(returns[0]['args'][0]) in ('403', '404'):
                    entry.update(status=int(returns[0]['args'][0]), file=returns[0]['file'], line=returns[0]['line'])
                    blocked_host = name or ' '.join(unresolved_hosts)
                    if blocked_host:
                        blocked_hosts.append((id(server), blocked_host, entry))
                else:
                    entry.update(file=loc['file'], line=loc['line'])
                    if forwarded:
                        entry['overridden'] = True
                answering.setdefault(id(server), [])
                if entry not in answering[id(server)]:
                    answering[id(server)].append(entry)
        rules = []
        for loc, declared_host, listen, server, scope_sets, host_unresolved in found:
            # allow / deny (ngx_http_access_module) in this location or around it: which client addresses get in
            # is a condition
            restricted = any(d['name'] in ('allow', 'deny') for d in access_context[id(loc)])
            inner = [d for d in loc['block']]
            proxy = next((d for d in inner if d['name'] == 'proxy_pass'), None)
            if proxy is None:
                if any(d['name'] == 'if' and any(x['name'] == 'proxy_pass' for x in d['block'] or []) for d in inner):
                    self.skip(kind, loc['file'], loc['line'], 'proxy_pass inside "if" is not modelled', ' '.join(loc['args']))
                missing = [d for d in inner if d.get('unresolved')]
                if missing and not any(d['name'] in ('return', 'try_files') for d in inner):
                    self.skip(kind, loc['file'], missing[0]['line'], 'included file is not in the repository (its proxy_pass, '
                              'if any, is not known)', 'include ' + ' '.join(map(str, missing[0]['args'])))
                continue
            modifier, path = location_of(loc)
            label = 'location ' + ' '.join(loc['args'])
            if modifier in ('~', '~*'):
                self.skip(kind, loc['file'], loc['line'], 'regular-expression location', label)
                continue
            if modifier == '@' or path.startswith('@'):
                continue
            url = proxy['args'][0] if proxy['args'] else ''
            if '${' in url:
                url = self.env_substitute(url, proxy['file'])
            values = literal_sets(inner, scope_sets)
            url = re.sub(r'\$(\w+)', lambda m: values.get(m.group(1), m.group(0)), url)
            if '$' in url:
                self.skip(kind, proxy['file'], proxy['line'], 'proxy_pass uses a variable', url)
                continue
            host, port, uri, problem = host_of(url)
            if problem:
                self.skip(kind, proxy['file'], proxy['line'], problem, url)
                continue
            if host in upstreams and len(set(upstreams[host])) == 1:
                host, port = upstreams[host][0]     # one server: name it; several stay under the upstream name
            elif host in upstreams:
                # several servers that are all one code service (instances of it): that service
                servers = set(upstreams[host])
                owners = {self.service_of_host(h) for h, _ in servers}
                if len(owners) == 1 and None not in owners:
                    host, port = owners.pop(), (next(iter({p for _, p in servers})) if len({p for _, p in servers}) == 1 else None)
            target = self.target(host, port, proxy['file'], proxy['line'], kind, url)
            if target is False: continue
            upstream = upstream_of(host, port)
            matcher = {'exact': path} if modifier == '=' else {'prefix': path}
            if not path.startswith('/'):
                self.skip(kind, loc['file'], loc['line'], 'location path does not start with "/"', label)
                continue
            rewrite = Rewrite()
            rewrites = [d for d in inner if d['name'] == 'rewrite']
            if rewrites:
                r = rewrites[0]
                flag = r['args'][2] if len(r['args']) > 2 else ''
                if len(rewrites) > 1 or flag != 'break':
                    # Without a flag (or with "last") nginx searches the locations again for the new path; "redirect" and
                    # "permanent" answer the client. Only "break" keeps the request in this location's proxy_pass.
                    self.skip(kind, r['file'], r['line'], 'rewrite without "break" (location search starts again, or a redirect) is not modelled', label)
                    continue
                rewrite.regex(r['args'][0], r['args'][1] if len(r['args']) > 1 else '')
            elif uri:
                rewrite.old, rewrite.new = path, uri
                if uri.endswith('/') and not path.endswith('/'):
                    # location /api + proxy_pass http://b/ : nginx forwards /api/x as //x. Backends normalise the doubled
                    # slash, so the rule is written as /x rather than a path no code can match.
                    rewrite.new = uri.rstrip('/')
                if modifier == '=':
                    rewrite = Rewrite()
                    rewrite.fixed(uri)
            if rewrite.problem:
                self.skip(kind, loc['file'], loc['line'], rewrite.problem, label)
                continue
            if rewrite.old == '/' and rewrite.new == '/':
                rewrite = Rewrite()
            shadowed = [] if modifier == '=' else [
                entry for entry in answering.get(id(server), [])
                if ((entry.get('prefix') or entry.get('exact')) != path or entry.get('exact') == path)
                and (entry.get('prefix') or entry.get('exact')).startswith(path)]
            where = {**(entry_of_host(declared_host) if declared_host else {}), **(listen or {}),
                     **({'upstream': upstream} if upstream else {}),
                     **({'host_unresolved': ' '.join(host_unresolved)} if host_unresolved else {})}
            # A virtual host containing only a gateway return has no target edge of its own.
            # Attach its explicit decision to overlapping forward candidates on other hosts.
            peer_stops = []
            for peer, hostname, entry in blocked_hosts:
                peer_path = entry.get('exact', entry.get('prefix'))
                if peer not in forwarding_servers and (peer_path == path or (modifier != '=' and peer_path.startswith(path))
                        or ('prefix' in entry and path.startswith(peer_path))):
                    peer_stops.append({**entry, 'host': hostname})
            if peer_stops:
                where['peer_stops'] = peer_stops
            controls = access_context[id(loc)]
            # A restriction in an ancestor, a conditional rewrite, or an unreadable include can
            # change the set of callers. Keep the configured directives as evidence. Never
            # infer an allowed client network from a hostname, listener port or response code.
            where['access_controls'] = [
                {'directive': d['name'], 'file': d['file'], 'line': d['line'],
                 **({'value': str(d['args'][0])} if d['name'] in ('allow', 'deny') and d['args'] else {}),
                 **({'value': ' '.join(str(m) for m in d['args'])} if d['name'] == 'limit_except'
                    and all(re.fullmatch('[A-Z]+', str(m)) for m in d['args']) else {})}
                for d in controls]
            where['unrestricted'] = (all(d['name'] == 'allow' and d['args'] == ['all'] for d in controls)
                                     and (modifier in ('=', '^~') or id(server) not in regex_servers))
            where['host_independent'] = len(server_ids) == 1 and not declared_host and not host_unresolved
            where['denied'] = bool(controls) and all(d['name'] == 'deny' and d['args'] == ['all'] for d in controls)
            local_return = next((d for d in controls if d['name'] == 'return' and d['args']), None)
            if local_return:
                where['local_response'] = str(local_return['args'][0])
            rules.append((0 if modifier == '=' else 1, -len(path), loc['line'], matcher, target, rewrite, where, shadowed,
                          loc['file'], ('remoteaddr',) if restricted else ()))
        for _, _, line, matcher, target, rewrite, where, shadowed, file, conditions in sorted(rules, key=lambda r: r[:3]):
            self.add(kind, gateway, file, line, matcher, target, rewrite, where=where, shadowed=shadowed, conditions=conditions)

    # ----- Kong declarative -----
    def kong(self, rel, doc):
        kind = 'kong'
        gateway = self.gateway_name(rel, kind)
        upstreams = {}
        for up in doc.get('upstreams') or []:
            if isinstance(up, dict) and up.get('name'):
                upstreams[up['name']] = [host_of(t.get('target', ''))[:2] for t in up.get('targets') or [] if isinstance(t, dict)]
        services, routes = {}, []

        def ref_name(ref):
            return (ref.get('name') or ref.get('id')) if isinstance(ref, dict) else ref

        def access(plugins):
            return {KONG_ACCESS_PLUGINS[p['name']] for p in plugins or [] if isinstance(p, dict)
                    and p.get('name') in KONG_ACCESS_PLUGINS and p.get('enabled', True) is not False and not p.get('consumer')}
        on_service, on_route, everywhere = {}, {}, set()
        for p in doc.get('plugins') or []:     # top-level plugins: global, or attached by service / route reference
            if not isinstance(p, dict) or p.get('consumer'): continue
            got = access([p])
            if p.get('route'): on_route.setdefault(ref_name(p['route']), set()).update(got)
            elif p.get('service'): on_service.setdefault(ref_name(p['service']), set()).update(got)
            else: everywhere |= got
        for svc in doc.get('services') or []:
            if not isinstance(svc, dict): continue
            on_service.setdefault(svc.get('name') or svc.get('id'), set()).update(access(svc.get('plugins')))
            if svc.get('url'):
                host, port, path, problem = host_of(svc['url'])
            else:
                host, port, path = str(svc.get('host') or '') or None, svc.get('port'), str(svc.get('path') or '')
                problem = None if host else 'service has no url/host'
            services[svc.get('name') or svc.get('id')] = (host, port, path, problem, svc.line)
            for route in svc.get('routes') or []:
                if isinstance(route, dict): routes.append((svc.get('name') or svc.get('id'), route))
        for route in doc.get('routes') or []:
            if isinstance(route, dict):
                ref = route.get('service')
                routes.append((ref.get('name') or ref.get('id') if isinstance(ref, dict) else ref, route))
        rules = []
        for sname, route in routes:
            line = getattr(route, 'line', 1)
            label = route.get('name') or sname
            if sname not in services:
                self.skip(kind, rel, line, f'route refers to unknown service {sname!r}', label)
                continue
            host, port, spath, problem, _ = services[sname]
            if problem:
                self.skip(kind, rel, line, problem, label)
                continue
            if host in upstreams:
                names = {h for h, _ in upstreams[host] if h}
                if len(names) == 1:
                    host, port = upstreams[host][0]
            target = self.target(host, port, rel, line, kind, label)
            if target is False: continue
            strip = route.get('strip_path', True) is not False
            hosts = [str(h) for h in route.get('hosts') or [] if h]
            conditions = everywhere | on_service.get(sname, set()) | access(route.get('plugins'))
            for key in {route.get('name'), route.get('id')} - {None}:
                conditions |= on_route.get(key, set())
            if route.get('headers'): conditions.add('header')
            for path in route.get('paths') or []:
                path = str(path)
                if path.startswith('~') or not path.startswith('/'):
                    self.skip(kind, rel, line, f'path {path!r} is a regular expression', label)
                    continue
                rewrite = Rewrite()
                spath_clean = (spath or '').rstrip('/')
                if strip:
                    rewrite.old, rewrite.new = path.rstrip('/') or '/', spath_clean
                    if rewrite.old == '/':
                        rewrite.old, rewrite.new = '', spath_clean
                elif spath_clean:
                    rewrite.new = spath_clean
                rules.append((-len(path), line, {'prefix': path}, target, rewrite, route.get('methods'), hosts, conditions))
        for _, line, matcher, target, rewrite, methods, hosts, conditions in sorted(rules, key=lambda r: r[:2]):
            for host in hosts or [None]:
                self.add(kind, gateway, rel, line, matcher, target, rewrite, methods, where=entry_of_host(host) if host else None,
                         conditions=conditions)

    # ----- Kubernetes Ingress / Gateway API -----
    def ingress(self, rel, doc):
        kind = 'kubernetes-ingress'
        meta = doc.get('metadata') or {}
        gateway = str(meta.get('name') or self.gateway_name(rel, 'ingress'))
        annotations = meta.get('annotations') or {}
        rewrite_target = annotations.get('nginx.ingress.kubernetes.io/rewrite-target')
        rules = []
        spec = doc.get('spec') or {}
        tls = {str(h).lower() for t in spec.get('tls') or [] if isinstance(t, dict) for h in t.get('hosts') or []}
        ingress_class = spec.get('ingressClassName') or annotations.get('kubernetes.io/ingress.class')
        conditions = self.ingress_conditions(annotations)
        if 'kong' in str(ingress_class or '').lower():
            conditions |= self.kong_global
        for rule in spec.get('rules') or []:
            for item in ((rule or {}).get('http') or {}).get('paths') or []:
                if not isinstance(item, dict): continue
                line = getattr(item, 'line', 1)
                backend = item.get('backend') or {}
                target = (backend.get('service') or {}).get('name') if isinstance(backend.get('service'), dict) else backend.get('serviceName')
                path = str(item.get('path') or '/')
                if not target:
                    self.skip(kind, rel, line, 'backend is not a Service', path)
                    continue
                rewrite = Rewrite()
                path_type = item.get('pathType') or 'ImplementationSpecific'
                if rewrite_target:
                    m = re.fullmatch(r'(/[A-Za-z0-9._~/-]*?)\(/\|\$\)\(\.\*\)', path)
                    rm = re.fullmatch(r'(/?[A-Za-z0-9._~/-]*?)/?\$2', str(rewrite_target))
                    if m and rm:
                        rewrite.old, rewrite.new = m.group(1), rm.group(1).rstrip('/')
                        matcher = {'segment_prefix': m.group(1)}
                    elif not re.search(r'[$()\[\]*+?]', path) and '$' not in str(rewrite_target):
                        matcher = {'segment_prefix': path.rstrip('/') or '/'} if path_type == 'Prefix' else {'prefix': path}
                        rewrite.fixed(rewrite_target)
                    else:
                        self.skip(kind, rel, line, f'rewrite-target {rewrite_target!r} with path {path!r} is not modelled', path)
                        continue
                elif re.search(r'[$()\[\]*+?]', path):
                    self.skip(kind, rel, line, f'path {path!r} is a regular expression', path)
                    continue
                elif path_type == 'Exact':
                    matcher = {'exact': path}
                elif path_type == 'Prefix':
                    matcher = {'segment_prefix': path.rstrip('/') or '/'} if path.rstrip('/') else {'prefix': '/'}
                else:
                    matcher = {'prefix': path}
                if rewrite.problem:
                    self.skip(kind, rel, line, rewrite.problem, path)
                    continue
                service_port = ((backend.get('service') or {}).get('port') or {}).get('number') \
                    if isinstance(backend.get('service'), dict) else backend.get('servicePort')
                upstream = k8s_upstream(target, service_port, meta.get('namespace'))
                target = self.target(str(target), None, rel, line, kind, path)
                if target is False: continue
                rules.append((0 if 'exact' in matcher else 1, -len(match_base(matcher)), line, matcher, target, rewrite,
                              (rule or {}).get('host'), upstream))
        for _, _, line, matcher, target, rewrite, host, upstream in sorted(rules, key=lambda r: r[:3]):
            where = entry_of_host(host) if isinstance(host, str) and host else {}
            if upstream: where['upstream'] = upstream
            if where.get('host') in tls or where.get('host_pattern') in tls: where['tls'] = True
            if ingress_class: where['ingress_class'] = str(ingress_class)
            self.add(kind, gateway, rel, line, matcher, target, rewrite, where=where, conditions=conditions)

    def httproute(self, rel, doc):
        kind = 'kubernetes-httproute'
        meta = doc.get('metadata') or {}
        spec = doc.get('spec') or {}
        parents = [p.get('name') for p in spec.get('parentRefs') or [] if isinstance(p, dict) and p.get('name')]
        gateway = str(parents[0] if parents else meta.get('name') or self.gateway_name(rel, 'gateway'))
        for rule in spec.get('rules') or []:
            if not isinstance(rule, dict): continue
            line = getattr(rule, 'line', 1)
            refs = [b for b in rule.get('backendRefs') or [] if isinstance(b, dict) and b.get('name')]
            backends = {b.get('name') for b in refs}
            if len(backends) != 1:
                self.skip(kind, rel, line, 'rule has no backend or splits traffic between several backends', meta.get('name'))
                continue
            upstream = k8s_upstream(refs[0]['name'], refs[0].get('port'), refs[0].get('namespace') or meta.get('namespace'))
            target = self.target(str(backends.pop()), None, rel, line, kind, meta.get('name'))
            if target is False: continue
            rewrite_spec = None
            for f in rule.get('filters') or []:
                if isinstance(f, dict) and f.get('type') == 'URLRewrite':
                    rewrite_spec = (f.get('urlRewrite') or {}).get('path') or {}
            for m in rule.get('matches') or [{'path': {'type': 'PathPrefix', 'value': '/'}}]:
                path = (m or {}).get('path') or {'type': 'PathPrefix', 'value': '/'}
                value, ptype = str(path.get('value') or '/'), path.get('type') or 'PathPrefix'
                if ptype == 'RegularExpression':
                    self.skip(kind, rel, line, 'regular-expression path', value)
                    continue
                matcher = {'exact': value} if ptype == 'Exact' else ({'segment_prefix': value.rstrip('/')} if value.rstrip('/') else {'prefix': '/'})
                rewrite = Rewrite()
                if rewrite_spec:
                    if rewrite_spec.get('type') == 'ReplacePrefixMatch' and ptype == 'PathPrefix':
                        rewrite.old, rewrite.new = value.rstrip('/') or '', str(rewrite_spec.get('replacePrefixMatch') or '').rstrip('/')
                    elif rewrite_spec.get('type') == 'ReplaceFullPath':
                        rewrite.fixed(rewrite_spec.get('replaceFullPath'))
                    else:
                        rewrite.fail('URLRewrite is not modelled')
                if rewrite.problem:
                    self.skip(kind, rel, line, rewrite.problem, value)
                    continue
                methods = [m.get('method')] if (m or {}).get('method') else None
                conditions = {name for key, name in (('headers', 'header'), ('queryParams', 'query')) if (m or {}).get(key)}
                for host in spec.get('hostnames') or [None]:
                    where = {**(entry_of_host(host) if host else {}), **({'upstream': upstream} if upstream else {})}
                    self.add(kind, gateway, rel, line, matcher, target, rewrite, methods, where=where or None, conditions=conditions)

    def k8s_object(self, rel, doc):
        """Kubernetes Service (type decides exposure) and workload (pod labels, container ports, images) for the catalog."""
        meta, spec = doc.get('metadata') or {}, doc.get('spec') or {}
        name, line = str(meta.get('name') or ''), getattr(doc, 'line', 1)
        if not name: return
        if doc.get('kind') == 'Service':
            kind = spec.get('type') or 'ClusterIP'
            if kind == 'ExternalName': return
            self.catalog.append({'kind': 'kubernetes-service', 'name': name, 'type': kind, 'selector': dict(spec.get('selector') or {}),
                                 'ports': [p.get('port') for p in spec.get('ports') or [] if isinstance(p, dict)],
                                 'exposure': 'public' if kind in ('LoadBalancer', 'NodePort') else 'internal', 'file': rel, 'line': line})
            return
        template = spec.get('template') or {}
        containers = ((template.get('spec') or {}).get('containers')) or []
        self.catalog.append({'kind': 'kubernetes-workload', 'name': name, 'labels': dict((template.get('metadata') or {}).get('labels') or {}),
                             'ports': [p.get('containerPort') for c in containers if isinstance(c, dict) for p in c.get('ports') or [] if isinstance(p, dict)],
                             'images': [str(c.get('image')) for c in containers if isinstance(c, dict) and c.get('image')],
                             'exposure': None, 'file': rel, 'line': line})

    # ----- run -----
    def guard(self, rel, handler, *args, **kwargs):
        """One unusual file must not lose the rules read from every other file."""
        before = len(self.rules)
        try:
            handler(*args, **kwargs)
        except Exception as exc:
            del self.rules[before:]
            self.skip('config', rel, 1, f'file could not be read as gateway configuration ({type(exc).__name__}: {str(exc)[:120]}); '
                                        'other files are not affected')

    def read_declared(self, rel):
        """A file sade-routing.yml names: read as its declared kind, whatever its name looks like."""
        kind, text = self.declared[rel]['kind'], self.read(rel)
        if text is None:
            return self.skip(kind, rel, 1, 'declared gateway file could not be read')
        if kind == 'nginx':
            return self.nginx(rel, text)
        if kind in ('spring-cloud-gateway', 'zuul'):
            if rel.lower().endswith(('.java', '.kt')): return self.scg_code(rel, text)
            name = rel.rsplit('/', 1)[-1]
            return self.spring_config(rel, config_server=not re.fullmatch(r'(application|bootstrap)(-[\w.-]+)?\.(ya?ml|properties)', name))
        for doc in load_yaml_docs(text):
            for item in (doc.get('items') if isinstance(doc, dict) and doc.get('kind') == 'List' else [doc]) or []:
                if not isinstance(item, dict): continue
                if kind == 'kong': self.kong(rel, item)
                elif kind == 'kubernetes-ingress' and item.get('kind') == 'Ingress': self.ingress(rel, item)
                elif kind == 'kubernetes-httproute' and item.get('kind') == 'HTTPRoute': self.httproute(rel, item)

    def run(self):
        from .routing_ir import load_declaration, ignored, connectivity, catalog
        files = self.files = self.walk()
        self.collect_context(files)
        self.declaration, self.declared = load_declaration(self.read, files, self.config)
        other = set()
        for rel in files[:MAX_FILES * 20]:
            name = rel.rsplit('/', 1)[-1]
            lower = name.lower()
            if ignored(self.declaration, rel):
                continue
            if rel in self.declared:
                self.guard(rel, self.read_declared, rel)
            elif re.fullmatch(r'(application|bootstrap)(-[\w.-]+)?\.(ya?ml|properties)', name):
                text = self.read(rel)
                if text and ('gateway' in text or 'zuul' in text): self.guard(rel, self.spring_config, rel)
            elif lower.endswith(('.java', '.kt')):
                text = self.read(rel)
                if text and 'RouteLocatorBuilder' in text: self.guard(rel, self.scg_code, rel, text)
            elif lower.endswith(('.conf', '.conf.template', '.nginx')) or lower == 'nginx.conf' or (
                    lower.endswith('.template') and (self.container_of(rel) or '').startswith('/etc/nginx/templates/')):
                text = self.read(rel)
                if text and ('proxy_pass' in text or re.search(r'(?<![\w$])include\s', text)):
                    self.guard(rel, self.nginx, rel, text)
            elif lower.endswith(('.yml', '.yaml', '.properties')) and self.config_server_file(rel):
                self.guard(rel, self.spring_config, rel, config_server=True)
            elif lower.endswith(('.yml', '.yaml')):
                text = self.read(rel)
                if not text: continue
                if '{{' in text and re.search(r'^kind:\s*(Ingress|HTTPRoute)\b', text, re.M):
                    self.skip('kubernetes', rel, 1, 'Helm/template file: rendered values are not known (render it and scan the output)')
                    continue
                if '{{' in text and not re.search(r'^\s*_format_version\s*:', text, re.M):
                    continue           # a templated Service / workload: deployment facts unknown until rendered
                if not re.search(r'^\s*_format_version\s*:|^kind:\s*(Ingress|HTTPRoute|Service|Deployment|StatefulSet|DaemonSet)\b', text, re.M):
                    if re.search(r'^\s*static_resources\s*:', text, re.M): other.add('Envoy')
                    if re.search(r'^apiVersion:\s*networking\.istio\.io/', text, re.M): other.add('Istio')
                    if 'traefik' in lower or re.search(r'traefik\.http\.routers', text): other.add('Traefik')
                    continue
                try: docs = load_yaml_docs(text)
                except Exception as exc:
                    self.skip('yaml', rel, 1, f'file could not be read as YAML ({type(exc).__name__})')
                    continue
                for doc in docs:
                    if not isinstance(doc, dict): continue
                    items = doc.get('items') if doc.get('kind') == 'List' else [doc]
                    for item in items or []:
                        if not isinstance(item, dict): continue
                        if item.get('_format_version'): self.guard(rel, self.kong, rel, item)
                        elif item.get('kind') == 'Ingress': self.guard(rel, self.ingress, rel, item)
                        elif item.get('kind') == 'HTTPRoute': self.guard(rel, self.httproute, rel, item)
                        elif item.get('kind') in ('Service', 'Deployment', 'StatefulSet', 'DaemonSet') and str(item.get('apiVersion') or '') in (
                                'v1', 'apps/v1'):
                            self.guard(rel, self.k8s_object, rel, item)
        self.dedupe()
        self.longest_match_first()
        notes = []
        if self.rules:
            by_kind = {}
            for r in self.rules:
                by_kind[r['evidence'][0]['kind']] = by_kind.get(r['evidence'][0]['kind'], 0) + 1
            notes.append(f'{len(self.rules)} rule(s) read from gateway configuration: '
                         + ', '.join(f'{k} {v}' for k, v in sorted(by_kind.items())) + '.')
            notes.append('Gateway names (from_service) come from spring.application.name, the compose service that mounts the '
                         'file, the Ingress/Gateway name or the folder name; register the gateway under that name (or an alias).')
        if self.skipped:
            notes.append(f'{len(self.skipped)} item(s) could not be written as rules exactly and were skipped (see "skipped").')
        if other:
            notes.append('Not read: ' + ', '.join(sorted(other)) + ' configuration was found; its routes are not in this file.')
        rules = self.rules[:5000]
        aliases = {s: sorted(a) for s, a in sorted(self.aliases.items())}
        operations = [o for o in self.report.get('operations') or [] if o.get('path')]
        reachability = connectivity(rules, operations, aliases)
        if reachability:
            counts = {}
            for r in reachability: counts[r['status']] = counts.get(r['status'], 0) + 1
            notes.append('Where the rules lead (reachability): ' + ', '.join(f'{k} {v}' for k, v in sorted(counts.items())) + '.')
        result = {'version': 1, 'rules': rules, 'notes': notes, 'scope': SCOPE,
                  'gateways': sorted(self.gateways.values(), key=lambda g: (g['name'], g['kind'])),
                  'skipped': self.skipped[:500], 'not_read': sorted(other),
                  'service_aliases': aliases, 'reachability': reachability,
                  'catalog': catalog(self, operations, self.declaration)}
        if self.declaration: result['declaration'] = self.declaration
        return result

    LONGEST_MATCH = {'nginx', 'kong', 'kubernetes-ingress'}

    def longest_match_first(self):
        """nginx, Kong and Ingress pick the most specific path, not the first rule written. The dashboard takes the first
        matching rule of a gateway, so those rules are ordered exact first, then longest path, across all files of the
        gateway (Spring Cloud Gateway and Zuul keep their declared order)."""
        groups = {}
        for i, rule in enumerate(self.rules):
            kind = rule['evidence'][0]['kind']
            if kind in self.LONGEST_MATCH:
                groups.setdefault((rule['from_service'], kind), []).append(i)
        for slots in groups.values():
            ordered = sorted((self.rules[i] for i in slots),
                             key=lambda r: (0 if 'exact' in r['match'] else 1, -len(match_base(r['match']))))
            for i, rule in zip(slots, ordered):
                self.rules[i] = rule

    def dedupe(self):
        seen, out = {}, []
        for rule in self.rules:
            hosts = tuple(sorted({str(e.get('host') or e.get('host_pattern') or e.get('host_unresolved')).lower()
                                  for e in rule.get('evidence') or []
                                  if e.get('host') or e.get('host_pattern') or e.get('host_unresolved')}))
            key = (rule['from_service'], repr(sorted(rule['match'].items())), hosts)
            env = rule['evidence'][0].get('env')
            full = key + (rule['target_service'], repr(rule.get('rewrite')))
            if rule['evidence'][0]['kind'] == 'nginx':
                full += (env, repr(rule.get('shadowed')), repr(rule['evidence'][0].get('access_controls')))
            if full in seen:          # the same forwarding in another file or profile: one rule, every file as evidence
                seen[full]['evidence'] += [e for e in rule['evidence'] if e not in seen[full]['evidence']][:5]
                continue
            if any(k[:3] == key and r['evidence'][0].get('env') == env for k, r in seen.items()):
                e = rule['evidence'][0]
                self.skip(e['kind'], e['file'], e['line'], 'same path and environment as an earlier rule with another target; '
                          'the earlier rule is kept', rule['target_service'])
                continue
            seen[full] = rule
            out.append(rule)
        # Rules without an environment first: a reader that takes the first match gets the default configuration.
        self.rules = sorted(out, key=lambda r: r['evidence'][0].get('env') is not None)
        for g in self.gateways.values():
            g['rules'] = sum(r['from_service'] == g['name'] and r['evidence'][0]['kind'] == g['kind'] for r in out)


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


def repo_path(base, path):
    """A path written relative to `base` (a compose file's folder, a build context) as a repository path."""
    return os.path.normpath(str(PurePosixPath(base) / str(path))).replace(os.sep, '/').lstrip('/') or '.'


def compose_defaults(text):
    """${NAME:-default} / ${NAME-default} in a compose value -> the default docker compose uses when NAME is unset."""
    return re.sub(r'\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}', r'\1', text)


def dockerfile_env(text):
    """ENV A=b C=d (with line continuations) and ENV A b -> {name: value}."""
    out = {}
    joined = re.sub(r'\\\r?\n', ' ', text)
    for m in re.finditer(r'^\s*ENV\s+(.+)$', joined, re.M | re.I):
        body = m.group(1).strip()
        if '=' not in body.split(None, 1)[0]:
            parts = body.split(None, 1)
            if len(parts) == 2:
                out[parts[0]] = parts[1].strip().strip('"\'')
            continue
        for k, v in re.findall(r'([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|\'[^\']*\'|\S*)', body):
            out[k] = v.strip('"\'')
    return out


def nginx_parse(text):
    """nginx configuration -> [{'name', 'args', 'line', 'block'}] (comments, quotes and nested blocks)."""
    tokens, i, line, n = [], 0, 1, len(text)
    while i < n:
        c = text[i]
        if c == '\n':
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif c == '#':
            while i < n and text[i] != '\n': i += 1
        elif c in '{};':
            tokens.append((c, line, True))
            i += 1
        elif c in '"\'':
            j = i + 1
            while j < n and text[j] != c:
                if text[j] == '\\': j += 1
                j += 1
            tokens.append((text[i + 1:j], line, False))
            line += text.count('\n', i, j)
            i = j + 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in '{};"\'':
                if text[j] == '$' and j + 1 < n and text[j + 1] == '{':
                    j = text.find('}', j) + 1 or n
                    continue
                j += 1
            tokens.append((text[i:j], line, False))
            i = j
    pos = 0
    def block(depth):
        nonlocal pos
        out, current = [], []
        while pos < len(tokens):
            tok, ln, special = tokens[pos]
            pos += 1
            if special and tok == ';':
                if current: out.append({'name': current[0][0], 'args': [t for t, _ in current[1:]], 'line': current[0][1], 'block': None})
                current = []
            elif special and tok == '{':
                if not current: raise ValueError(f'"{{" without a directive on line {ln}')
                d = {'name': current[0][0], 'args': [t for t, _ in current[1:]], 'line': current[0][1], 'block': None}
                d['block'] = block(depth + 1)
                out.append(d)
                current = []
            elif special and tok == '}':
                if depth == 0: raise ValueError(f'unexpected "}}" on line {ln}')
                return out
            else:
                current.append((tok, ln))
        if depth: raise ValueError('missing "}"')
        return out
    return block(0)


def extract_route_map(files, report=None, repo_label=None, config=None, keep=None):
    """files: the source snapshot (path -> text). keep: a dict that receives the Extractor ('context')."""
    extractor = Extractor(files, report, repo_label, config)
    result = extractor.run()
    if keep is not None:
        keep['context'] = extractor
    return result
