"""A concrete request's logical receiver, separate from its physical HTTP transport."""
from sade_code_worker.scan.api_matching import match_target_api
from .proxy_targets import service_target
from .routing_ir import matches, rewrite


def transport_key(service, edge):
    call = edge.get('http_call') or {}
    entry = edge.get('entry_api') or {}
    return (service, tuple((s.get('file'),s.get('line')) for s in edge.get('evidence') or []),
            entry.get('method'),entry.get('path'),call.get('method'),call.get('path'))


def enrich_receivers(apis, nodes, edges, extra, compose):
    rules = extra.get('rules') or []
    gateways = {r['from_service'] for r in rules}
    if not gateways:
        return
    by_service = {s: sorted((r for r in rules if r['from_service']==s),key=lambda r:r['registration_order'])
                  for s in gateways}
    facts = {}
    for fact in extra.get('http_transports') or []:
        facts.setdefault(fact['key'],[]).append(fact['endpoint'])
    for edge in edges:
        if edge['kind']!='http_call':
            continue
        source=(nodes.get(edge['from']) or {}).get('name')
        endpoints=facts.get(transport_key(source,edge),[])
        if not endpoints:
            continue
        endpoint=endpoints[0]
        if any(e!=endpoint for e in endpoints):
            continue
        call=edge['http_call']
        evidence=list(edge['evidence'])
        probe={'from_service':source,'target_endpoint':{**endpoint,'port':endpoint['port'] if endpoint.get('port') is not None else
                (443 if endpoint.get('scheme')=='https' else 80)},'evidence':evidence}
        initial=service_target(probe,extra,compose)
        service=initial.get('service')
        # Ambiguous local transports are retained as unresolved attempts, never assigned a gateway.
        if service not in gateways and not (set(initial.get('candidates') or []) & gateways):
            continue
        call['transport']=dict(endpoint)
        result={'resolution':'unresolved','conditions':[],'hops':[],'evidence':evidence}
        call['forwarding']=result
        conditions=list(initial['conditions'])
        method,path=call.get('method'),call.get('path')
        if initial['resolution']=='unresolved':
            result['conditions']=conditions
            continue
        if not method or method=='*' or not path or not path.startswith('/') or any(c in path for c in '{}?*'):
            result['conditions']=['request_method_or_path_unresolved']
            continue
        visited=set()
        for _ in range(8):
            if service in visited:
                result['conditions']=['proxy_cycle']
                break
            visited.add(service)
            if service not in gateways:
                if extra.get('app_counts',{}).get(service)!=1 or len({r['port'] for r in extra.get('listeners',[]) if r['service']==service})!=1:
                    result['conditions']=['receiver_app_or_port_ambiguous']
                    break
                candidates=[]
                folded_matches = 0
                for api in apis:
                    if api['service']['name']!=service or api.get('code',{}).get('framework')!='express':
                        continue
                    found,_=match_target_api(method,path,[api],service)
                    if isinstance(api.get('path'), str):
                        folded, _ = match_target_api(method, path.casefold(),
                            [{**api, 'path': api['path'].casefold()}], service)
                        folded_matches += bool(folded)
                    if found:
                        candidates.append((api,found))
                if len(candidates)!=1 or folded_matches > 1:
                    result['conditions']=['receiver_missing_or_ambiguous']
                    break
                api,reference=candidates[0]
                key=(service,api['code']['file'],api['code']['line'],api['method'])
                if key not in extra.get('receiver_registrations',set()):
                    result['conditions']=['receiver_registration_unverified']
                    break
                if method in extra.get('receiver_method_blocks', {}).get(key, set()):
                    result['conditions']=['receiver_middleware_method_unverified']
                    break
                result.update(resolution='candidate' if conditions else 'resolved',service=service,path=path,
                              conditions=sorted(set(conditions)))
                result['receiver_candidate' if conditions else 'receiver']=reference
                break
            if extra.get('app_counts',{}).get(service)!=1:
                result['conditions']=['gateway_app_ambiguous']
                break
            selected=None
            for rule in by_service[service]:
                if matches(rule,frozenset({method}),path):
                    selected=rule
                    break
                if matches(rule,frozenset({method}),path.casefold()) or any(
                        isinstance(v,str) and path.casefold().startswith(v.casefold())
                        for k,v in rule['match'].items() if k in {'segment_prefix','prefix','exact'}):
                    result['conditions']=['proxy_case_matching_unmodelled']
                    break
            if result['conditions']:
                break
            if selected is None:
                result['conditions']=['proxy_rule_missing']
                break
            if selected.get('conditions'):
                result['conditions']=list(selected['conditions'])
                break
            if method in selected.get('blocked_methods', ()):
                result['conditions']=['proxy_middleware_method_unverified']
                break
            changed=rewrite(selected,path)
            change=selected.get('rewrite') or {}
            if (changed is None or change.get('replace_prefix')==path and change.get('with')
                    and not change['with'].endswith('/')):
                result['conditions']=['proxy_rewrite_unresolved']
                break
            changed=changed or '/'
            if not changed.startswith('/'):
                result['conditions']=['proxy_rewrite_unresolved']
                break
            target=selected['service_target']
            for e in target['evidence']:
                if e not in evidence:
                    evidence.append(e)
            if target['resolution']=='unresolved':
                result['conditions']=list(target['conditions'])
                break
            result['hops'].append({'gateway':service,'path':path,'forwarded_path':changed,
                                   'target':target['service'],'resolution':target['resolution'],
                                   'evidence':[{'file':e['file'],'line':e['line']} for e in selected['evidence']]})
            conditions.extend(target['conditions'])
            service,path=target['service'],changed
        else:
            result['conditions']=['proxy_hop_limit']
