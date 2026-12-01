"""A routing declaration (sade-routing.yml, or YAML entered with a code scan): parse, check, and match its files.

The backend previews it against the commit a scan will read; the code worker reads the same document.

    version: 1
    gateways:
      - name: edge-nginx                 # from_service of its rules
        kind: nginx                      # nginx | caddy | spring-cloud-gateway | zuul | kong | kubernetes-ingress | kubernetes-httproute
        files: [infra/gateway/*.conf]    # globs from the repository root
        role: edge                       # edge: reachable from outside | internal
        hosts: [api.example.com]         # public hosts in front of it (optional)
        env: prod                        # optional; otherwise read from the file
    services:                            # deployment facts the files do not show (optional)
      - name: order-service
        exposure: internal               # public | internal
        hosts: [order.internal]
    ignore: [legacy/**]                  # files never read as gateway configuration
"""
import fnmatch

KINDS = {'nginx', 'caddy', 'spring-cloud-gateway', 'zuul', 'kong', 'kubernetes-ingress', 'kubernetes-httproute'}
NAMES = ('sade-routing.yml', 'sade-routing.yaml')
MAX_TEXT_BYTES = 64 * 1024
MAX_GATEWAYS = 50


def listed(value):
    """A YAML list, or one value written without brackets (files: nginx.conf)."""
    return [value] if isinstance(value, (str, int)) else value if isinstance(value, list) else []


def parse(text):
    """-> (document or None, problems)."""
    import yaml
    if len(text.encode('utf-8')) > MAX_TEXT_BYTES:
        return None, [f'the declaration is larger than {MAX_TEXT_BYTES // 1024} KiB']
    try:
        docs = [doc for doc in yaml.safe_load_all(text) if doc is not None]
    except yaml.YAMLError as exc:
        return None, [f'not readable as YAML ({type(exc).__name__})']
    if len(docs) > 1:
        return None, ['write one YAML document']
    return (docs[0] if docs else {}), []


def validate(doc):
    """-> (problems, normalized); normalized keeps the usable entries, None when the document is not a mapping."""
    if not isinstance(doc, dict):
        return ['the document must be a YAML mapping'], None
    problems = []
    if doc.get('version') not in (1, '1', None):
        problems.append(f'unsupported version {doc.get("version")} (only 1 is supported)')
    gateways = []
    gateway_defs = doc.get('gateways', [])
    if not isinstance(gateway_defs, list):
        problems.append('gateways must be a list')
        gateway_defs = []
    if len(gateway_defs) > MAX_GATEWAYS:
        problems.append(f'at most {MAX_GATEWAYS} gateways may be declared')
    for i, g in enumerate(gateway_defs[:MAX_GATEWAYS]):
        if not isinstance(g, dict):
            problems.append(f'gateways[{i}]: must be a mapping')
            continue
        if not isinstance(g.get('name'), str) or not g['name'].strip():
            problems.append(f'gateways[{i}]: requires a non-empty name')
            continue
        if not isinstance(g.get('kind'), str) or g['kind'] not in KINDS:
            problems.append(f'gateways[{i}] ({g["name"]}): kind must be one of {", ".join(sorted(KINDS))}')
            continue
        if g.get('role') and g['role'] not in ('edge', 'internal'):
            problems.append(f'gateways[{i}] ({g["name"]}): role must be edge or internal')
        files = [str(p).strip('/') for p in listed(g.get('files')) if str(p).strip('/')]
        if not files:
            problems.append(f'gateways[{i}] ({g["name"]}): files is required')
        gateways.append({'name': g['name'][:100], 'kind': g['kind'], 'files': files,
                         'role': g.get('role') if g.get('role') in ('edge', 'internal') else None,
                         'hosts': [str(h).lower() for h in listed(g.get('hosts')) if h],
                         'env': str(g['env']) if g.get('env') else None})
    services = []
    service_defs = doc.get('services', [])
    if not isinstance(service_defs, list):
        problems.append('services must be a list')
        service_defs = []
    for i, s in enumerate(service_defs):
        if not isinstance(s, dict) or not s.get('name'):
            problems.append(f'services[{i}]: requires a name')
            continue
        if s.get('exposure') and s['exposure'] not in ('public', 'internal'):
            problems.append(f'services[{i}] ({s["name"]}): exposure must be public or internal')
        services.append({'name': str(s['name']),
                         'exposure': s.get('exposure') if s.get('exposure') in ('public', 'internal') else None,
                         'hosts': [str(h).lower() for h in listed(s.get('hosts')) if h]})
    ignore = [str(p).strip('/') for p in listed(doc.get('ignore'))]
    return problems, {'version': 1, 'gateways': gateways, 'services': services, 'ignore': ignore}


def patterns(normalized):
    return [pattern for gateway in (normalized or {}).get('gateways', []) for pattern in gateway['files']]


def match(normalized, paths):
    """Each gateway's files in `paths` (the commit's tree), and the patterns that matched nothing."""
    paths = sorted(paths)
    gateways, problems = [], []
    for i, gateway in enumerate((normalized or {}).get('gateways', [])):
        found, unmatched = set(), []
        for pattern in gateway['files']:
            hits = [path for path in paths if fnmatch.fnmatchcase(path, pattern)]
            found.update(hits)
            if not hits:
                unmatched.append(pattern)
        if unmatched:
            problems.append(f'gateways[{i}] ({gateway["name"]}): no file matches {", ".join(unmatched)}')
        gateways.append({**gateway, 'files': sorted(found), 'unmatched': unmatched})
    return gateways, problems


def check(text, paths):
    """Preview: what a scan of these paths would read for this declaration."""
    doc, problems = parse(text)
    if doc is None:
        return {'problems': problems, 'gateways': [], 'services': [], 'ignore': []}
    problems, normalized = validate(doc)
    if normalized is None:
        return {'problems': problems, 'gateways': [], 'services': [], 'ignore': []}
    gateways, missing = match(normalized, paths)
    return {'problems': problems + missing, 'gateways': gateways, 'services': normalized['services'],
            'ignore': normalized['ignore']}
