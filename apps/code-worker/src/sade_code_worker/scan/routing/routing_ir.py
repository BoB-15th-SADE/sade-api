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

from .gateway_routes import PROXY_KINDS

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
    return any(fnmatch.fnmatchcase(rel, p) for p in (declaration or {}).get('ignore') or [])


# ---------- rule matching ----------
ANY = None          # a method set that is not narrowed: every method
WAYS = 20           # ways in read per operation


def narrow(methods, rule):
    """The methods a request can still have after passing `rule`: ANY, or a frozenset (empty = none passes).
    '*' in a rule, or no methods at all, does not narrow."""
    own = [str(m).upper() for m in (rule.get('match') or {}).get('methods') or []]
    if not own or '*' in own:
        return methods
    own = frozenset(own)
    return own if methods is ANY else methods & own


def method_set(method):
    """An operation's method as a method set: '*' or no method is ANY (never one method picked for it)."""
    return ANY if method in (None, '', '*') else frozenset({str(method).upper()})


def matches(rule, methods, path):
    """Does `rule` take a request at `path` with one of `methods` (ANY = any method)?"""
    if narrow(methods, rule) == frozenset():
        return False
    match = rule.get('match') or {}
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


CONFIG_KINDS = {'nginx', 'caddy', 'spring-cloud-gateway', 'zuul', 'kong'}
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


def hop_limit_reached(rules_walked):
    """One limit for both directions: a chain holds at most MAX_HOPS gateway rules. Walking on from a chain that
    already holds MAX_HOPS rules is cut (TOO_MANY_HOPS), never read as the end of the chain."""
    return rules_walked >= MAX_HOPS


def connectivity(rules, operations, aliases):
    """Per rule, what its forwarded request reaches, following gateway hops (at most MAX_HOPS rules in a chain).
    The request keeps the methods every rule on the way lets through: a rule that takes none of them is not a
    branch, and only an operation with one of them is reached. A prefix rule also reaches what sits under its
    forwarded prefix; of several branches the best outcome is reported:
       REACHES_CODE           a scanned service with an operation at (or under) the forwarded path
       NO_MATCHING_OPERATION  a scanned service, but none of its operations sits there with a method that gets through
       TARGET_NOT_IN_SCAN     a service not in this scan (other repository or third party)
       NO_FORWARD_RULE        another gateway in this scan, but none of its rules takes the forwarded request
       TARGET_UNKNOWN         the configuration does not name the target, or the rewrite cannot be applied
       LOOP                   the next rule is already on the chain
       TOO_MANY_HOPS          the chain already holds MAX_HOPS rules and goes on: cut, its end is unknown"""
    services = services_of(operations, aliases)
    by_gateway = {}
    for i, r in enumerate(rules):
        by_gateway.setdefault(str(r['from_service']).lower(), []).append(i)

    memo = {}

    def follow(i, path, prefix, methods, seen):
        """-> ((status, hops, forwarded path), cut)."""
        key = (i, path, prefix, methods)
        if key in memo: return memo[key], False
        result, cut = walk(i, path, prefix, methods, seen)
        # a LOOP / TOO_MANY_HOPS below depends on the rules walked before; only an outcome that cannot change is kept
        if not cut or result[0] == 'REACHES_CODE': memo[key] = result
        return result, cut

    def walk(i, path, prefix, methods, seen):
        """-> ((status, hops, forwarded path), cut: some branch below was LOOP / TOO_MANY_HOPS)."""
        rule = rules[i]
        methods = narrow(methods, rule)
        path = rewrite(rule, path)
        target = rule.get('target_service')
        if target is None or path is None: return ('TARGET_UNKNOWN', [], path), False
        key = str(target).lower()
        if key not in by_gateway:
            label = services.get(key)
            if not label: return ('TARGET_NOT_IN_SCAN', [target], path), False
            reached = any(o.get('service') == label and template_covers(o['path'], path, prefix)
                          and (methods is ANY or method_set(o.get('method')) is ANY or method_set(o.get('method')) <= methods)
                          for o in operations)
            return ('REACHES_CODE' if reached else 'NO_MATCHING_OPERATION', [target], path), False
        branches = []
        for j in by_gateway[key]:
            below = sample(rules[j])
            if matches(rules[j], methods, path):
                branches.append((j, path))
            elif prefix and below.startswith(path.rstrip('/') + '/') and matches(rules[j], methods, below):
                branches.append((j, below))          # a deeper path under the forwarded prefix
        if not branches: return ('NO_FORWARD_RULE', [target], path), False
        if hop_limit_reached(len(seen)): return ('TOO_MANY_HOPS', [target], path), True
        best, cut = None, False
        for j, p in branches:
            if j in seen:
                result, below_cut = ('LOOP', [], p), True
            else:
                result, below_cut = follow(j, p, prefix and 'exact' not in (rules[j].get('match') or {}), methods, seen | {j})
            cut = cut or below_cut
            if best is None or RANK.index(result[0]) < RANK.index(best[0]): best = result
        return (best[0], [target] + best[1], best[2]), cut

    out = []
    for i, rule in enumerate(rules):
        (status, hops, forwarded), _ = follow(i, sample(rule), 'exact' not in (rule.get('match') or {}), ANY, {i})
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
    if first.get('kind') in PROXY_KINDS:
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

    def takers(target, methods, path):
        """Rules that hand a request to `target` at `path`: [(rule, path at its gateway, methods after it)]."""
        out = []
        for i in into.get(name(target), []):
            r = rules[i]
            outside = unrewrite(r, path)
            if outside is None: continue
            after = narrow(methods, r)
            if after == frozenset() or not matches(r, methods, re.sub(r'\{[^}]+\}', 'x', outside)): continue
            out.append((i, outside, after))
        return out

    memo = {}

    def back(target, methods, path, chain):
        """Ways a request reaches `target` at `path`, walked with the same limit as connectivity:
        ([(outside path, rules from the one next to `target` to the entry rule, methods)], {cut: 'LOOP' | 'TOO_MANY_HOPS'
        | 'TOO_MANY_WAYS'}, the rules whose place on the chain the walk looked at). At most WAYS ways are read."""
        key = (name(target), methods, path, len(chain))
        if key in memo and not memo[key][2] & set(chain):
            # the same walk from here: no rule it decided on is on this chain, so only the chain before it differs
            found, cut, seen = memo[key]
            return [(outside, chain + rest, after) for outside, rest, after in found], cut, seen
        found, cut, seen = [], set(), set()
        for i, outside, after in takers(target, methods, path):
            seen.add(i)
            if len(found) >= WAYS:
                cut.add('TOO_MANY_WAYS')
                break
            if i in chain:
                cut.add('LOOP')
                continue
            here = chain + [i]
            upstream = takers(rules[i]['from_service'], after, outside)
            seen.update(k for k, _, _ in upstream)
            if upstream and all(k in here for k, _, _ in upstream):
                # every rule that hands it to this rule's gateway is already on the chain: this rule only closes a
                # loop; the request enters at the rule before it, not here
                cut.add('LOOP')
                continue
            if upstream and hop_limit_reached(len(here)):
                cut.add('TOO_MANY_HOPS')         # the chain goes on past the limit: where it starts is not known
                continue
            deeper, deeper_cut, deeper_seen = (back(rules[i]['from_service'], after, outside, here) if upstream
                                               else ([], set(), set()))
            cut |= deeper_cut
            seen |= deeper_seen
            if deeper:
                room = WAYS - len(found)
                if len(deeper) > room:
                    cut.add('TOO_MANY_WAYS')
                found += deeper[:room]
            elif 'TOO_MANY_HOPS' not in deeper_cut:
                found.append((outside, here, after))     # no rule further up takes it (or each one only loops): it enters here
        if not seen & set(chain):
            memo[key] = ([(outside, walked[len(chain):], after) for outside, walked, after in found], cut, seen)
        return found, cut, seen

    out = {}
    for op in operations:
        if not op.get('id') or not op.get('path') or not op.get('service'): continue
        urls = []
        own = method_set(op.get('method'))
        ways, cut, _ = back(op['service'], own, op['path'], [])
        for outside, walked, methods in ways:
            i, last = walked[-1], walked[0]
            chain = [rules[k]['from_service'] for k in reversed(walked)]
            r = rules[i]
            e = r['evidence'][0]
            hop = rules[last]['evidence'][0]        # the rule that hands the request to the service
            edge, why = edge_of(r['from_service'], r, gateways, entries)
            for j in reversed(walked[:-1]):          # every rule after the entry, in request order
                next_rule = rules[j]
                evidence = next_rule['evidence'][0]
                if ((e.get('env') and evidence.get('env') and e['env'] != evidence['env'])
                        or (evidence['kind'] in PROXY_KINDS and (not evidence.get('unrestricted')
                            or evidence.get('host_unresolved') or next_rule.get('target_confirmed') is False))):
                    edge, why = None, 'downstream forwarding conditions unverified'
                    break
            # conditions the reader does not model (Header, RemoteAddr, Cookie, Query, ...) decide who gets through:
            # such a way in is never the basis for "reachable from outside"
            conditions = sorted({c for k in walked for c in rules[k].get('conditions') or ()})
            host = e.get('host') or e.get('host_pattern')
            scheme = 'https' if e.get('tls') else 'http'
            urls.append({'url': (f'{scheme}://{host}' if host else '') + outside, 'path': outside, 'host': host,
                         'gateways': chain, 'edge': edge, 'basis': why, 'env': e.get('env'), 'stage': e.get('stage'),
                         'observation_level': observation_level(e.get('kind', '')),
                         'evidence': {'file': e['file'], 'line': e['line']},
                         # an operation for every method ('*') reached only through rules that take some of them
                         **({'methods': sorted(methods)} if own is ANY and methods is not ANY else {}),
                         **({'conditions': conditions} if conditions else {}),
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
        conditioned = sorted({c for u in urls if u['edge'] and u.get('conditions') for c in u['conditions']})
        if any(u['edge'] and not u.get('conditions') for u in urls) or \
                any(d['exposure'] == 'public' and d.get('env') not in DEV for d in direct):
            status = 'EXPOSED'
        elif conditioned:
            status, reason = 'UNKNOWN', ('reached from outside only through gateway rules that also require conditions '
                                         'not read (' + ', '.join(conditioned) + ')')
        elif dev_public:
            status, reason = 'UNKNOWN', f'published only in development configuration ({dev_public[0]["evidence"]["file"]})'
        elif cut:
            status, reason = 'UNKNOWN', ('a gateway chain to it is longer than ' + str(MAX_HOPS) + ' rules: where it starts is not known'
                                         if 'TOO_MANY_HOPS' in cut else f'more than {WAYS} ways in: not all were read'
                                         if 'TOO_MANY_WAYS' in cut else 'a gateway chain to it loops back to a rule already on it')
        elif declared_internal or (urls and all(u['edge'] is False for u in urls)):
            status = 'INTERNAL_ONLY'
        else:
            # no published port is not proof: a gateway written in code (or not in this scan) may still forward to it
            status = 'UNKNOWN'
            reason = ('no port published and no gateway rule to it was read' if direct and not urls else
                      'reached only through gateways not shown to be reachable from outside' if urls else None)
        if urls or direct or cut or status != 'UNKNOWN':
            out[op['id']] = {'status': status, 'urls': urls, 'direct': direct, **({'reason': reason} if reason else {})}
    return out
