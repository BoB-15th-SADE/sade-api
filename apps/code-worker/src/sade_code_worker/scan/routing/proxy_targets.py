"""Express proxy transport and logical service identity are separate stages."""

from ipaddress import ip_address

LOOPBACK = {'localhost', '127.0.0.1', '::1'}


def service_target(rule, extra, compose):
    endpoint = rule['target_endpoint']
    out = {'resolution': 'unresolved', 'conditions': ['service_network_not_established'],
           'evidence': [{'file': e['file'], 'line': e['line']} for e in rule['evidence']]}
    containers = extra.get('container_services') or {}
    caller = containers.get(rule['from_service'])
    if caller:
        if endpoint['host'].rstrip('.') == 'localhost':
            return out
        try:
            ip_address(endpoint['host'])
        except ValueError:
            pass
        else:
            return out         # Literal IPs bypass Compose DNS aliases.
    if caller and endpoint['scheme'] == 'http':
        if (compose.services[caller].network_mode is not None
                or compose.services[caller].file in compose.unresolved_network_files
                or compose.services[caller].startup_overridden
                or compose.services[caller].extra_host_names is None
                or endpoint['host'].rstrip('.') in compose.services[caller].extra_host_names):
            return out
        keys = compose.host_candidates(caller, endpoint['host'])
        services = [service for service, key in containers.items() if key in keys]
        if len(keys) != 1 or len(services) != 1:
            return out
        service = services[0]
        if (compose.services[containers[service]].network_mode is not None
                or compose.services[containers[service]].file in compose.unresolved_network_files
                or compose.services[containers[service]].startup_overridden):
            return out
        rows = [row for row in extra.get('listeners') or [] if row['service'] == service
                and row['port'] == endpoint['port'] and row['bind'] in (None, '0.0.0.0', '::')]
        if rows:
            evidence = []
            for source in [*out['evidence'], *({'file': compose.services[key].file, 'line': compose.services[key].line}
                                             for key in (caller, containers[service])),
                           *(row['source'] for row in rows)]:
                if source not in evidence:
                    evidence.append(source)
            return {'resolution': 'resolved', 'service': service, 'basis': 'compose_network',
                    'conditions': [], 'evidence': evidence}
        return out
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
