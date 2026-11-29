"""Language-independent OpenAPI generation from analysis results."""
import json
import re
from .model import schema_union
from . import __version__

# Frameworks of the v0.6+ adapters; Go operations keep the v0.5 export unchanged.
NON_GO_FRAMEWORKS = ('spring', 'jaxrs', 'servlet', 'kotlin-spring', 'fastapi', 'flask', 'django', 'express', 'nestjs', 'nextjs', 'aspnetcore')
# The operation's router is not mounted anywhere the scanner found: its path is relative, not the served address.
MOUNT_UNKNOWN = {'ROUTER_MOUNT_NOT_FOUND', 'ROUTER_NOT_MOUNTED', 'PATH_PREFIX_UNRESOLVED'}
# Example/value keywords whose content is data, not schema (a 'pattern' key inside them is not a regex).
_DATA_KEYS = {'example', 'examples', 'default', 'enum', 'const'}


def _mount_unknown(diagnostics, unresolved_prefix=None):
    return bool(unresolved_prefix) or any(d.get('code') in MOUNT_UNKNOWN for d in diagnostics or [])


def _strip_evidence(node):
    if isinstance(node, dict): return {k: _strip_evidence(v) for k, v in node.items() if k != 'x-sade-evidence'}
    if isinstance(node, list): return [_strip_evidence(v) for v in node]
    return node


def _go_components(spec):
    """Go operations carry their struct schemas inline; each named struct becomes one '#/components/schemas' entry
    referenced by `$ref` (smaller, readable files). Same Go type with different observed content gets a numbered name.
    The inventory keeps the inline schemas."""
    schemas = spec.setdefault('components', {}).setdefault('schemas', {})
    seen = {}                       # stripped JSON -> component name

    def convert(node):
        if isinstance(node, list): return [convert(v) for v in node]
        if not isinstance(node, dict): return node
        node = {k: (v if k.startswith('x-sade-') and k != 'x-sade-alternative-registrations' else convert(v)) for k, v in node.items()}
        typ = node.get('x-sade-go-type')
        if isinstance(typ, str) and node.get('type') == 'object' and isinstance(node.get('properties'), dict):
            key = json.dumps(_strip_evidence(node), sort_keys=True)
            name = seen.get(key)
            if name is None:
                base = re.sub(r'[^A-Za-z0-9_.-]', '_', typ.rsplit('/', 1)[-1]) or 'Object'
                name, n = base, 2
                while name in schemas: name, n = f'{base}_{n}', n + 1
                schemas[name] = node; seen[key] = name
            return {'$ref': '#/components/schemas/' + name}
        return node

    for item in spec.get('paths', {}).values():
        for method, operation in list(item.items()):
            if isinstance(operation, dict) and 'x-sade-framework' not in operation:     # Go operations only
                for part in ('requestBody', 'responses', 'parameters', 'x-sade-alternative-registrations'):
                    if part in operation: operation[part] = convert(operation[part])
    if not schemas: spec['components'].pop('schemas')
    if not spec['components']: spec.pop('components')


def _drop_unusable_patterns(node):
    """A source regex the validator cannot compile (other regex dialects, Express '(*)') stays as x-sade-source-pattern;
    the invalid 'pattern' keyword would make the whole service specification invalid."""
    todo = [node]
    while todo:                       # iterative: specifications can be nested deeper than the recursion limit
        node = todo.pop()
        if isinstance(node, list):
            todo.extend(node)
            continue
        if not isinstance(node, dict): continue
        if isinstance(node.get('pattern'), str):
            try:
                re.compile(node['pattern'])
            except (re.error, RecursionError, OverflowError):
                node['x-sade-source-pattern'] = node.pop('pattern')
        todo.extend(value for key, value in node.items() if key not in _DATA_KEYS and not key.startswith('x-'))


def export_services(report, *, pure=False):
    services = {}
    templates = {}   # service -> {path with anonymous params: first spelling}; OpenAPI forbids two spellings of one template
    for op in report['operations']:
        service = op['service']
        spec = services.setdefault(service, {'openapi': '3.1.0',
            'info': {'title': service + ' source API inventory', 'version': __version__},
            'paths': {}, 'x-sade-analysis-limits': report['analysis']['limits']})
        if report.get('source_repository') and 'x-sade-source' not in spec['info']:
            spec['info']['x-sade-source'] = report['source_repository']
        if (report.get('servers') or {}).get(service) and 'servers' not in spec:
            spec['servers'] = report['servers'][service]
        for name, scheme in ((report.get('security_schemes') or {}).get(service) or {}).items():
            spec.setdefault('components', {}).setdefault('securitySchemes', {}).setdefault(name, scheme)
        if op['method'] == '*':
            # Methodless / any-method / fallback registrations are not expanded into invented
            # methods; they stay visible here instead of being silently dropped.
            entry = {'operationId': op['id'], 'path': op['path'], 'x-sade-source': op['source'], 'x-sade-handler': op['handler']}
            for key in ('raw_path', 'wildcard', 'framework', 'conditional'):
                if op.get(key) is not None: entry['x-sade-' + key.replace('_', '-')] = op[key]
            spec.setdefault('x-sade-catch-all-routes', []).append(entry)
            continue
        method = op['method'].lower()
        if method not in ('get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace'): continue
        path = op['path'].replace('{$}', '')
        path = re.sub(r'\{([\w]+)\.\.\.\}', r'{\1}', path)
        operation = {'operationId': op['id'], 'x-sade-source': op['source'],
                     'x-sade-handler': op['handler'], 'x-sade-diagnostics': op['diagnostics'], 'responses': {}}
        if op.get('bindings'): operation['x-sade-binding-observations'] = op['bindings']
        documentation = op.get('documentation')
        if documentation:
            # From the handler's Go doc comment: documentation, never used to create operations or fields.
            operation['summary'] = documentation['summary']
            if documentation.get('description'): operation['description'] = documentation['description']
            operation['x-sade-documentation-origin'] = documentation['x-sade-origin']
        security = []
        for wrapper in (op.get('access') or {}).get('wrappers', []):
            reads = wrapper.get('reads_auth_header')
            if not reads: continue
            for header in reads['headers']:
                if header.lower() == 'authorization':
                    name, scheme = ('bearerAuth', {'type': 'http', 'scheme': 'bearer'}) if reads['bearer_literal'] else \
                                   ('authorizationHeader', {'type': 'apiKey', 'in': 'header', 'name': 'Authorization'})
                else:
                    name = 'apiKey_' + re.sub(r'[^A-Za-z0-9_]', '_', header)
                    scheme = {'type': 'apiKey', 'in': 'header', 'name': header}
                scheme = {**scheme, 'x-sade-origin': 'middleware-header-read', 'x-sade-evidence': reads['evidence'],
                          'description': 'Middleware ' + wrapper['name'] + ' reads this header; enforcement is not verified.'}
                spec.setdefault('components', {}).setdefault('securitySchemes', {}).setdefault(name, scheme)
                if {name: []} not in security: security.append({name: []})
        if security:
            # Header-reading middleware plus any requirement the adapter declared (library auth, query/cookie keys)
            for name in op.get('security_requirements') or []:
                if not any(name in r for r in security): security.append({name: list((op.get('security_scopes') or {}).get(name, []))})
            operation['security'] = security
            operation['x-sade-security-origin'] = 'middleware-header-read'
        elif op.get('security_requirements'):
            scopes = op.get('security_scopes') or {}
            operation['security'] = [{name: list(scopes.get(name, []))} for name in op['security_requirements']]
            if op.get('security_optional'): operation['security'].append({})   # anonymous access is also accepted
            operation['x-sade-security-origin'] = op.get('security_origin') or 'framework-security-declaration'
        if op.get('access') and op['access'].get('wrappers') and 'x-sade-access' not in operation and op.get('framework') in NON_GO_FRAMEWORKS:
            operation['x-sade-access'] = {k: op['access'][k] for k in ('authentication_declared', 'authorization_declared', 'requirements', 'wrappers', 'basis')}
        if op.get('tags'):
            operation['tags'] = op['tags']
            if op.get('tag_origin'): operation['x-sade-tag-origin'] = op['tag_origin']
        if op.get('conditional'): operation['x-sade-conditional'] = op['conditional']
        if op.get('x_conditions'): operation['x-sade-mapping-conditions'] = op['x_conditions']
        if op.get('operation_name'): operation['x-sade-operation-name'] = op['operation_name']
        if op.get('deprecated'): operation['deprecated'] = True
        if op.get('framework') in NON_GO_FRAMEWORKS: operation['x-sade-framework'] = op['framework']
        if op.get('request_candidate_schema') is not None:
            operation['x-sade-request-candidate-not-usable-body'] = op['request_candidate_schema']
        names = re.findall(r'\{([^{}]+)\}', path)
        if names:
            operation['parameters'] = [{'name': name, 'in': 'path', 'required': True, 'schema': {'type': 'string'},
                                        'x-sade-type-status': 'unrefined-path-placeholder'} for name in names]
        observed = [p for p in op.get('parameters', []) if p['in'] != 'path' or p['name'] in names]
        if observed:
            merged = {(p['in'], p['name']): p for p in operation.get('parameters', [])}
            merged.update({(p['in'], p['name']): p for p in observed})
            operation['parameters'] = list(merged.values())
        if operation.get('parameters'):
            operation['parameters'] = [dict(p) for p in operation['parameters']]  # never mutate the inventory
        wildcard = op.get('wildcard')
        if wildcard:
            # A catch-all matches several path segments; OpenAPI has no syntax for that, so the
            # template keeps a single {name} and the operation/parameter carry an explicit marker.
            operation['x-sade-wildcard'] = True
            operation['x-sade-wildcard-detail'] = wildcard
            for parameter in operation.get('parameters', []):
                if parameter['name'] == wildcard.get('parameter'):
                    parameter['x-sade-wildcard'] = True
                    parameter['description'] = 'Catch-all: may contain several path segments (\'/\' included).'
        if op.get('conditional'):
            operation['x-sade-conditional'] = op['conditional']
        if op.get('unresolved_prefix'):
            operation['x-sade-unresolved-prefix'] = op['unresolved_prefix']
        if op.get('raw_path') is not None and op['raw_path'] != path:
            operation['x-sade-raw-path'] = op['raw_path']
        for parameter in operation.get('parameters', []):
            pattern = (op.get('path_patterns') or {}).get(parameter['name'])
            if pattern and parameter['in'] == 'path':
                parameter['schema'] = {**parameter['schema'], 'x-sade-router-pattern': pattern}
            if parameter['name'] in (op.get('optional_segments') or []):
                parameter['x-sade-optional-segment'] = True
        bodies=op.get('request_bodies',{}) or ({'application/json':op['request_schema']} if op['request_schema'] is not None else {})
        if bodies:
            operation['requestBody'] = {'content': {media:{'schema':schema} for media,schema in bodies.items()},
                                        'x-sade-presence': 'decode-observed-not-body-requiredness-proof'}
            for media, content in operation['requestBody']['content'].items():
                if not media.startswith('multipart/'): continue
                schema = content['schema'] or {}
                if isinstance(schema.get('$ref'), str):
                    schema = (report.get('components') or {}).get(schema['$ref'].rsplit('/', 1)[-1], {})
                parts = {name: {'contentType': prop['x-sade-part-content-type']} for name, prop in (schema.get('properties') or {}).items()
                         if isinstance(prop, dict) and prop.get('x-sade-part-content-type')}
                if parts: content['encoding'] = parts
            if op.get('request_body_required') is not None:
                operation['requestBody']['required'] = bool(op['request_body_required'])
                operation['requestBody']['x-sade-presence'] = 'declared-request-body'
        for status, items in op['responses'].items():
            if status != 'default' and not re.fullmatch(r'[1-5]\d{2}', status): continue
            response = {'description': 'Source-derived response; branch reachability not verified', 'content': {}}
            origins = [i['origin'] for i in items if i.get('origin')]
            if origins:
                response['description'] = 'Source-derived response (' + '; '.join(dict.fromkeys(origins)) + ')'
            documented = [i['documented_description'] for i in items if i.get('documented_description')]
            if documented:
                response['description'] = documented[0]
                response['x-sade-description-origin'] = 'openapi-annotation'
                if origins: response['x-sade-response-origin'] = '; '.join(dict.fromkeys(origins))
            if items and all(i.get('reachability') == 'possible' for i in items): response['x-sade-reachability'] = 'possible'
            for media in sorted({i['media_type'] for i in items if i['media_type']}):
                response['content'][media] = {'schema': schema_union([i['schema'] for i in items if i['media_type'] == media])}
            if status in ('204', '304') or status.startswith('1') or not response['content']:
                response.pop('content', None)  # no body observed for this status
            if status in ('301', '302', '303', '307', '308'):
                response.setdefault('headers', {'Location': {'description': 'Redirect target', 'schema': {'type': 'string'}}})
            operation['responses'][status] = response
        if not operation['responses']:
            operation['responses'] = {'default': {'description': 'Unresolved response; no verified status or body', 'x-sade-unknown': True}}
        canonical = templates.setdefault(service, {}).setdefault(re.sub(r'\{[^{}]+\}', '{}', path), path)
        if canonical != path:
            # /x/{id} and /x/{url} are one template for OpenAPI: keep the first spelling, rename this one's path parameters.
            rename = dict(zip(re.findall(r'\{([^{}]+)\}', path), re.findall(r'\{([^{}]+)\}', canonical)))
            for parameter in operation.get('parameters', []):
                if parameter['in'] == 'path' and parameter['name'] in rename:
                    parameter['x-sade-name-as-written'] = parameter['name']
                    parameter['name'] = rename[parameter['name']]
            operation['x-sade-path-as-written'] = path
            path = canonical
        existing = spec['paths'].setdefault(path, {}).get(method)
        if existing and op.get('framework') in NON_GO_FRAMEWORKS and existing.get('x-sade-source', {}).get('file') != op['source'].get('file') and \
                (_mount_unknown(op['diagnostics'], op.get('unresolved_prefix')) or
                 _mount_unknown(existing.get('x-sade-diagnostics'), existing.get('x-sade-unresolved-prefix'))):
            # Same relative path from routers whose mount prefix is unknown (e.g. route files auto-loaded at runtime):
            # different APIs, not alternatives of one. Listed whole, never merged into the first one's responses.
            existing.setdefault('x-sade-unmerged-same-path-registrations', []).append(operation)
        elif existing and op.get('framework') in NON_GO_FRAMEWORKS and existing.get('x-sade-framework') in NON_GO_FRAMEWORKS:
            # Same method + path, chosen by Accept/Content-Type/params/headers (content negotiation): one OpenAPI
            # operation whose responses list every handler's media types.
            for status, response in operation['responses'].items():
                target = existing['responses'].setdefault(status, response)
                if target is response: continue
                for media, content in (response.get('content') or {}).items():
                    current = target.setdefault('content', {}).setdefault(media, content)
                    if current is not content and current != content:
                        current['schema'] = schema_union([current.get('schema'), content.get('schema')])
            for media, content in ((operation.get('requestBody') or {}).get('content') or {}).items():
                existing.setdefault('requestBody', {'content': {}})['content'].setdefault(media, content)
            existing.setdefault('x-sade-alternative-registrations', []).append(
                {k: operation[k] for k in ('operationId', 'x-sade-handler', 'x-sade-source') if k in operation} |
                ({'x-sade-mapping-conditions': operation['x-sade-mapping-conditions']} if 'x-sade-mapping-conditions' in operation else {}))
        elif existing:
            existing.setdefault('x-sade-alternative-registrations', []).append(operation)
        else:
            spec['paths'][path][method] = operation
    components = report.get('components') or {}
    if components:
        for spec in services.values():
            used, todo = set(), [spec]
            while todo:
                node = todo.pop()
                if isinstance(node, dict):
                    ref = node.get('$ref')
                    if isinstance(ref, str) and ref.startswith('#/components/schemas/'):
                        name = ref.rsplit('/', 1)[-1]
                        if name not in used and name in components:
                            used.add(name); todo.append(components[name])
                    todo.extend(node.values())
                elif isinstance(node, list):
                    todo.extend(node)
            if used:
                spec.setdefault('components', {})['schemas'] = {k: components[k] for k in sorted(used)}
    for spec in services.values():
        _go_components(spec)
        _drop_unusable_patterns(spec)
    if pure:
        return {service: _pure_openapi(spec) for service, spec in services.items()}
    return services


def _pure_openapi(spec):
    """Keep only standard OpenAPI fields; CodeScan evidence stays in code_inventory.json."""
    import copy
    spec = copy.deepcopy(spec)
    for path in spec.get('paths', {}).values():
        for operation in path.values():
            if not isinstance(operation, dict):
                continue
            if operation.get('operationId'):
                operation['operationId'] = 'oas_' + operation['operationId']
            responses = operation.get('responses') or {}
            for status, response in list(responses.items()):
                if response.get('x-sade-unknown'):
                    del responses[status]
                    continue
                for media in (response.get('content') or {}).values():
                    schema = media.get('schema')
                    if schema is None or schema == {} or (isinstance(schema, dict) and schema.get('x-sade-unknown')):
                        media.pop('schema', None)
            if not responses:
                operation.pop('responses', None)

    def clean(value):
        if isinstance(value, list):
            return [clean(item) for item in value]
        if isinstance(value, dict):
            return {key: clean(item) for key, item in value.items() if not key.startswith('x-')}
        return value

    return clean(spec)
