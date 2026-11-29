"""Routing facts on top of the gateway rules (route-map.json):

  declaration   sade-routing.yml: gateway files the search does not find, their kind, role and public hosts
  connectivity  does each rule lead somewhere: scanned code, another gateway's rule, or nothing in this scan
  catalog       deployment facts in the repository: compose services, Kubernetes Services / workloads, Spring ports
  exposure      per operation, the outside URLs that reach it (gateway rules walked backwards) and
                EXPOSED / INTERNAL_ONLY / UNKNOWN

A declaration adds to what is found automatically; it never removes a rule. Everything stays a declaration read from
files, not proof of traffic.

The declaration format is in sade_common.routing_declaration: a sade-routing.yml at the repository root, or YAML
entered with the code scan (which replaces the file).
"""
import fnmatch
import re

from sade_common import routing_declaration as spec

MAX_HOPS = 8
DEV = {'dev', 'develop', 'development', 'local'}     # a port published only in these files says nothing about production
REQUEST = 'scan request'


def load_declaration(read, files, config=None):
    """-> ({'file', 'gateways', 'services', 'ignore', 'problems'}, {file: gateway entry}) or (None, {})."""
    config = config or {}
    repository_file = next((n for n in spec.NAMES if n in files), None)
    if config.get('routing_declaration_text') is not None:
        name, text = REQUEST, config['routing_declaration_text']
    elif repository_file:
        name, text = repository_file, read(repository_file) or ''
    else:
        return None, {}
    doc, problems = spec.parse(text)
    normalized = None
    if doc is not None:
        problems, normalized = spec.validate(doc)
    if normalized is None:
        return {'file': name, 'problems': problems}, {}
    gateways, missing = spec.match(normalized, files)
    if name == REQUEST and repository_file:
        problems.append(f'{repository_file} in the repository was not read: the scan request supplied the declaration')
    declared = {}
    for gateway in gateways:
        for f in gateway['files']:
            declared.setdefault(f, {key: gateway[key] for key in ('name', 'kind', 'role', 'hosts', 'env')})
    return {'file': name, 'gateways': [{k: v for k, v in g.items() if k != 'unmatched'} for g in gateways],
            'services': normalized['services'], 'ignore': normalized['ignore'],
            'problems': problems + missing}, declared


def ignored(declaration, rel):
    return any(fnmatch.fnmatch(rel, p) for p in (declaration or {}).get('ignore') or [])


# ---------- rule matching ----------
def matches(rule, method, path):
    match = rule.get('match') or {}
    if match.get('methods') and method not in match['methods']:
        return False
    for answered in rule.get('shadowed') or ():
        # a longer location of the same server answers it itself (nginx return 404 / try_files): never forwarded here
        if path == answered.get('exact') or ('prefix' in answered and path.startswith(answered['prefix'])):
            return False
    if 'exact' in match:
        return path == match['exact']
    if 'segment_prefix' in match:
        prefix = match['segment_prefix'].rstrip('/')
        return path == prefix or path.startswith(prefix + '/')
    if 'prefix' in match:
        return path.startswith(match['prefix'])
    if 'template' in match:
        pattern = re.sub(r'\\\{[^{}]+\\\}', r'[^/]+', re.escape(match['template']))
        return bool(re.fullmatch(pattern + ('.*' if match.get('tail') else ''), path))
    return False


def rewrite(rule, path):
    change = rule.get('rewrite') or {}
    if 'path' in change:
        return change['path']
    if 'replace_prefix' in change:
        prefix = change['replace_prefix']
        return change['with'] + path[len(prefix):] if path.startswith(prefix) else None
    return path


# ---------- connectivity ----------
def sample(rule):
    """A request path the rule matches: its exact path, or its prefix."""
    m = rule.get('match') or {}
    value = m.get('exact') or m.get('segment_prefix') or m.get('prefix') or m.get('template') or '/'
    return re.sub(r'\{[^}]+\}', 'x', value)


def template_covers(op_path, path, prefix):
    """Does an operation path template sit at `path` (exact) or under it (prefix)?"""
    want = [s for s in path.strip('/').split('/') if s]
    have = [s for s in op_path.strip('/').split('/') if s]
    if len(have) < len(want) or (not prefix and len(have) != len(want)): return False
    return all(h == w or h.startswith('{') for h, w in zip(have, want))


def services_of(operations, aliases):
    """{lower-case name or alias: service label} for the scanned services."""
    out = {}
    for label in {o.get('service') for o in operations if o.get('service')}:
        out[label.lower()] = label
        for alias in aliases.get(label) or []: out.setdefault(str(alias).lower(), label)
    return out


CONFIG_KINDS = {'nginx', 'spring-cloud-gateway', 'zuul', 'kong'}
DEPLOY_KINDS = {'kubernetes-ingress', 'kubernetes-httproute', 'kubernetes-service', 'kubernetes-workload', 'compose'}


def observation_level(kind):
    """Classify gateway/catalog evidence into config, deploy or declared.

    config:   the rule was read from a gateway configuration file (nginx, Spring Cloud Gateway, etc.)
    deploy:   the rule or catalog entry was read from a deployment manifest (k8s, compose)
    declared: the entry was manually declared in sade-routing.yml
    """
    if kind in CONFIG_KINDS:
        return 'config'
    if kind in DEPLOY_KINDS:
        return 'deploy'
    if kind == 'declared' or kind == 'spring':
        return 'declared'
    return 'config'


RANK = ['REACHES_CODE', 'NO_MATCHING_OPERATION', 'TARGET_NOT_IN_SCAN', 'NO_FORWARD_RULE', 'TARGET_UNKNOWN', 'LOOP', 'TOO_MANY_HOPS']


def connectivity(rules, operations, aliases):
    """Per rule, what its forwarded request reaches, following gateway hops (at most MAX_HOPS). A prefix rule also
    reaches what sits under its forwarded prefix; of several branches the best outcome is reported:
       REACHES_CODE           a scanned service with an operation at (or under) the forwarded path
       NO_MATCHING_OPERATION  a scanned service, but none of its operations sits there
       TARGET_NOT_IN_SCAN     a service not in this scan (other repository or third party)
       NO_FORWARD_RULE        another gateway in this scan, but none of its rules takes the forwarded path
       TARGET_UNKNOWN         the configuration does not name the target, or the rewrite cannot be applied
       LOOP / TOO_MANY_HOPS   the hops do not end"""
    services = services_of(operations, aliases)
    by_gateway = {}
    for i, r in enumerate(rules):
        by_gateway.setdefault(str(r['from_service']).lower(), []).append(i)

    memo = {}

    def follow(i, path, prefix, seen):
        if (i, path, prefix) not in memo:
            memo[(i, path, prefix)] = walk(i, path, prefix, seen)
        return memo[(i, path, prefix)]

    def walk(i, path, prefix, seen):
        rule = rules[i]
        path = rewrite(rule, path)
        target = rule.get('target_service')
        if target is None or path is None: return 'TARGET_UNKNOWN', [], path
        key = str(target).lower()
        if key not in by_gateway:
            label = services.get(key)
            if not label: return 'TARGET_NOT_IN_SCAN', [target], path
            reached = any(o.get('service') == label and template_covers(o['path'], path, prefix) for o in operations)
            return ('REACHES_CODE' if reached else 'NO_MATCHING_OPERATION'), [target], path
        if len(seen) >= MAX_HOPS: return 'TOO_MANY_HOPS', [target], path
        method = ((rule.get('match') or {}).get('methods') or ['GET'])[0]
        branches = []
        for j in by_gateway[key]:
            below = sample(rules[j])
            if matches(rules[j], method, path):
                branches.append((j, path))
            elif prefix and below.startswith(path.rstrip('/') + '/') and matches(rules[j], method, below):
                branches.append((j, below))          # a deeper path under the forwarded prefix
        if not branches: return 'NO_FORWARD_RULE', [target], path
        best = None
        for j, p in branches:
            if j in seen:
                result = ('LOOP', [], p)
            else:
                result = follow(j, p, prefix and 'exact' not in (rules[j].get('match') or {}), seen | {j})
            if best is None or RANK.index(result[0]) < RANK.index(best[0]): best = result
        return best[0], [target] + best[1], best[2]

    out = []
    for i, rule in enumerate(rules):
        status, hops, forwarded = follow(i, sample(rule), 'exact' not in (rule.get('match') or {}), {i})
        level = observation_level((rule.get('evidence') or [{}])[0].get('kind', ''))
        out.append({'rule': i, 'from_service': rule['from_service'], 'path': sample(rule), 'status': status,
                    'hops': [rule['from_service']] + hops, 'forwarded_path': forwarded,
                    'observation_level': level})
    return out


# ---------- deployment catalog ----------
def catalog(extractor, operations, declaration):
    """Catalog entries with the scanned service each one runs (by name, alias, pod selector or image name)."""
    from .gateway_routes import env_of_path
    services = services_of(operations, {k: sorted(v) for k, v in extractor.aliases.items()})
    entries = [dict(e) for e in extractor.catalog]
    workloads = [e for e in entries if e['kind'] == 'kubernetes-workload']
    for e in entries:
        if e.get('service'): continue
        runs = [e]
        if e['kind'] == 'kubernetes-service' and e.get('selector'):
            runs += [w for w in workloads if w.get('labels') and all(w['labels'].get(k) == v for k, v in e['selector'].items())]
        names = [r['name'] for r in runs] + [re.split(r'[:@]', i.rsplit('/', 1)[-1])[0] for r in runs for i in r.get('images') or []]
        e['service'] = next((services[n.lower()] for n in names if n.lower() in services), None)
    for module, info in sorted(extractor.spring.items()):
        label = services.get(str(info.get('name') or '').lower())
        if label and info.get('port'):
            entries.append({'kind': 'spring', 'name': info['name'], 'service': label, 'ports': [info['port']], 'exposure': None,
                            'file': module})
    for s in (declaration or {}).get('services') or []:
        entries.append({'kind': 'declared', 'name': s['name'], 'service': services.get(s['name'].lower()), 'ports': [],
                        'exposure': s['exposure'], 'hosts': s['hosts'], 'file': declaration['file']})
    for e in entries:
        env = env_of_path(str(e.get('file') or ''))
        if env and e['kind'] != 'spring': e['env'] = env
        e['observation_level'] = observation_level(e['kind'])
    return entries


# ---------- exposure: code operation -> outside URLs ----------
def unrewrite(rule, path):
    """The request path at the rule's gateway that becomes `path` after its rewrite, or None."""
    rw = rule.get('rewrite') or {}
    if 'path' in rw:
        m = rule.get('match') or {}
        return (m.get('exact') or m.get('segment_prefix') or m.get('prefix') or m.get('template')) if template_covers(path, rw['path'], False) else None
    if 'replace_prefix' in rw:
        new = rw.get('with') or ''
        if new and not (path == new or path.startswith(new.rstrip('/') + '/')): return None
        return rw['replace_prefix'].rstrip('/') + '/' + path[len(new):].lstrip('/') if path[len(new):].strip('/') else rw['replace_prefix']
    return path


def edge_of(gateway, rule, gateways, entries):
    """(True | False | None, why) for 'is this gateway reachable from outside'."""
    g = next((x for x in gateways if x['name'] == gateway), {})
    first = rule['evidence'][0]
    if first.get('kind') == 'nginx':
        if rule.get('target_confirmed') is False:
            return None, 'deployment target not confirmed'
        if not first.get('env'):
            return None, 'applicable environment unknown'
        if first.get('host_unresolved'):
            return None, 'virtual host unresolved'
        if not (first.get('host') or first.get('host_pattern') or first.get('host_independent')):
            return None, 'host-dependent virtual servers'
        if not first.get('unrestricted'):
            return None, 'gateway access conditions require verification'
        if first.get('entry_role'):
            return first['entry_role'] == 'edge', 'declared role ' + first['entry_role']
        configured = {c.get('exposure') for c in entries if c.get('name') == gateway
                      and c.get('env') == first['env'] and c.get('exposure')}
        if configured == {'internal'}:
            return False, 'internal gateway in this environment'
        # A container port alone can be bound on a private machine; its published address
        # is not proof of a public network entry. Use an explicitly declared public entry.
        if any(c.get('kind') == 'declared' and c.get('name') == gateway and c.get('exposure') == 'public'
               for c in entries):
            return True, 'declared public entry'
        return None, 'gateway entry scope unknown'
    if g.get('role'): return g['role'] == 'edge', 'declared role ' + g['role']
    # compose override files (docker-compose.prod.yml) do not remove the base file's ports: one public entry is enough
    own = [c for c in entries if c['name'] == gateway and c.get('exposure')]
    public = next((c for c in own if c['exposure'] == 'public' and c.get('env') not in DEV), None)
    if public: return True, f'{public["kind"]} public ({public["file"]})'
    dev_only = next((c for c in own if c['exposure'] == 'public'), None)
    e = (rule.get('evidence') or [{}])[0]
    if e.get('kind') in ('kubernetes-ingress', 'kubernetes-httproute'): return True, e['kind']
    host = e.get('host') or e.get('host_pattern')
    named = host and host not in ('localhost', '127.0.0.1', '::1')
    if named or e.get('tls') or 443 in (e.get('listen') or []):
        return True, 'public entry in configuration (host, TLS or port 443)'
    if dev_only: return None, f'published only in development configuration ({dev_only["file"]})'
    if own: return False, f'{own[0]["kind"]} internal (no published port)'
    return None, 'not shown to be reachable from outside'


def exposure(route_map, operations):
    """{operation id: {'status', 'urls': [...], 'direct': [...]}} from rules walked backwards and the catalog."""
    rules, gateways = route_map.get('rules') or [], route_map.get('gateways') or []
    entries = route_map.get('catalog') or []
    services = services_of(operations, route_map.get('service_aliases') or {})
    name = lambda s: services.get(str(s or '').lower(), str(s or '').lower())     # one key per service or gateway
    into = {}
    for i, r in enumerate(rules):
        if r.get('target_service'): into.setdefault(name(r['target_service']), []).append(i)

    def back(target, method, path, chain, depth):
        """Return the outside path and exact rule indices, in entry-to-service order."""
        found = []
        for i in into.get(name(target), []):
            r = rules[i]
            outside = unrewrite(r, path)
            if outside is None or i in chain or not matches(r, method, re.sub(r'\{[^}]+\}', 'x', outside)): continue
            upstream = depth < MAX_HOPS and bool(into.get(name(r['from_service'])))
            deeper = back(r['from_service'], method, outside, chain + [i], depth + 1) if upstream else []
            found += deeper or [(outside, [i, *reversed(chain)])]
        return found

    out = {}
    for op in operations:
        if not op.get('id') or not op.get('path') or not op.get('service'): continue
        method = op.get('method') if op.get('method') not in (None, '*') else 'GET'
        urls = []
        for outside, indices in back(op['service'], method, op['path'], [], 0)[:20]:
            r = rules[indices[0]]
            e = r['evidence'][0]
            hop = rules[indices[-1]]['evidence'][0]
            chain = [rules[j]['from_service'] for j in indices]
            edge, why = edge_of(r['from_service'], r, gateways, entries)
            for j in indices[1:]:
                next_rule = rules[j]
                evidence = next_rule['evidence'][0]
                if ((e.get('env') and evidence.get('env') and e['env'] != evidence['env'])
                        or (evidence['kind'] == 'nginx' and (not evidence.get('unrestricted')
                            or evidence.get('host_unresolved') or next_rule.get('target_confirmed') is False))):
                    edge, why = None, 'downstream forwarding conditions unverified'
                    break
            host = e.get('host') or e.get('host_pattern')
            scheme = 'https' if e.get('tls') else 'http'
            urls.append({'url': (f'{scheme}://{host}' if host else '') + outside, 'path': outside, 'host': host,
                         'gateways': chain, 'edge': edge, 'basis': why, 'env': e.get('env'), 'stage': e.get('stage'),
                         'observation_level': observation_level(e.get('kind', '')),
                         'evidence': {'file': e['file'], 'line': e['line']},
                         'forward': {'env': hop.get('env'), **({'upstream': hop['upstream']} if hop.get('upstream') else {}),
                                     'evidence': {'file': hop['file'], 'line': hop['line']}}})
        basis = {'compose': 'ports published on the host by docker compose', 'kubernetes-service': 'Kubernetes Service type',
                 'declared': 'declared in sade-routing.yml'}
        direct = [{'kind': c['kind'], 'name': c['name'], 'exposure': c['exposure'], 'ports': c.get('ports') or [], 'env': c.get('env'),
                   'basis': basis.get(c['kind'], c['kind']) + (' ' + c['type'] if c.get('type') else ''),
                   'evidence': {'file': c['file'], 'line': c.get('line')}} for c in entries
                  if c.get('service') == op['service'] and c.get('exposure') and c['kind'] != 'spring']
        declared_internal = any(d['kind'] == 'declared' and d['exposure'] == 'internal' for d in direct)
        reason = None
        dev_public = [d for d in direct if d['exposure'] == 'public' and d.get('env') in DEV]
        if any(u['edge'] for u in urls) or any(d['exposure'] == 'public' and d.get('env') not in DEV for d in direct):
            status = 'EXPOSED'
        elif dev_public:
            status, reason = 'UNKNOWN', f'published only in development configuration ({dev_public[0]["evidence"]["file"]})'
        elif declared_internal or (urls and all(u['edge'] is False for u in urls)):
            status = 'INTERNAL_ONLY'
        else:
            # no published port is not proof: a gateway written in code (or not in this scan) may still forward to it
            status = 'UNKNOWN'
            reason = ('no port published and no gateway rule to it was read' if direct and not urls else
                      'reached only through gateways not shown to be reachable from outside' if urls else None)
        if urls or direct or status != 'UNKNOWN':
            out[op['id']] = {'status': status, 'urls': urls, 'direct': direct, **({'reason': reason} if reason else {})}
    return out
