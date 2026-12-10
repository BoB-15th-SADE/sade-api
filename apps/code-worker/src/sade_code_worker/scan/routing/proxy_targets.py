"""Express proxy transport and logical service identity are separate stages."""

LOOPBACK = {'localhost', '127.0.0.1', '::1'}


def local_service_target(rule, extra):
    endpoint = rule['target_endpoint']
    out = {'resolution': 'unresolved', 'conditions': ['service_network_not_established'],
           'evidence': [{'file': e['file'], 'line': e['line']} for e in rule['evidence']]}
    containers = set(extra.get('container_services') or [])
    if endpoint['scheme'] != 'http' or endpoint['host'] not in LOOPBACK or rule['from_service'] in containers:
        return out
    candidates = {}
    for row in extra.get('listeners') or []:
        if row['service'] in containers or row['port'] != endpoint['port']:
            continue
        bind = row['bind']
        if bind is not None and bind != endpoint['host'] and not (
                bind == '0.0.0.0' and endpoint['host'] in {'localhost', '127.0.0.1'}
                or bind == '::' and endpoint['host'] in {'localhost', '::1'}):
            continue
        candidates.setdefault(row['service'], []).append(row['source'])
    if len(candidates) == 1:
        service, evidence = next(iter(candidates.items()))
        out.update(resolution='candidate', service=service, basis='listen_port',
                   conditions=['shared_runtime_network_unverified'], evidence=evidence)
    elif candidates:
        out.update(candidates=sorted(candidates), conditions=['ambiguous_listen_port'],
                   evidence=[source for sources in candidates.values() for source in sources])
    return out
