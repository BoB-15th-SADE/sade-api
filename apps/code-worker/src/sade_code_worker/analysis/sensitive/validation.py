"""Frozen Code Scan contracts and pure semantic checks, extracted from integration.
No dashboard projection, runtime lookup, DB access, or network schema resolution.
"""
import functools
import hashlib
import copy
import json
import re
from pathlib import Path
from urllib.parse import unquote, urldefrag
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema_specifications import REGISTRY
from referencing import Resource

CONTRACTS = Path(__file__).with_name("contracts")
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}


class InputContractError(ValueError):
    """Safe diagnostic metadata; never includes the rejected source value."""
    code = 'INPUT_CONTRACT_INVALID'

    def __init__(self, kind, at):
        self.artifact = {'inventory': 'code_inventory.json', 'flow': 'code_flow.json',
                         'openapi': 'OpenAPI'}[kind]
        self.at = at
        super().__init__(f'{kind} contract at {at}: {self.code} ({self.artifact})')

@functools.lru_cache(maxsize=3)
def validator(kind):
    name = {'inventory': 'code_inventory', 'flow': 'code_flow', 'openapi': 'openapi'}[kind]
    schema = json.loads((CONTRACTS / (name + '.schema.json')).read_text(encoding='utf-8'))
    registry = REGISTRY
    if kind == 'openapi':
        # Pinned official OpenAPI resources are bundled: validation never downloads a schema.
        resources = json.loads((CONTRACTS / 'openapi_resources.json').read_text(encoding='utf-8'))['schemas']
        registry = registry.with_resources((uri, Resource.from_contents(value)) for uri, value in resources.items())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, registry=registry, format_checker=FormatChecker())

def validate(kind, document):
    error = next(validator(kind).iter_errors(document), None)
    if error:
        at = '/' + '/'.join(str(p).replace('~', '~0').replace('/', '~1') for p in error.absolute_path)
        raise InputContractError(kind, at)


def validate_flow(document, diagnostics):
    """Isolate one optional, unresolved call-site field for classification only."""
    projected = document
    if diagnostics is not None and isinstance(document, dict) and isinstance(document.get('edges'), list):
        for index, edge in enumerate(document['edges']):
            if not isinstance(edge, dict) or not isinstance(edge.get('http_call'), dict):
                continue
            path = edge['http_call'].get('path')
            if (edge.get('kind') != 'http_call' or edge.get('resolution') != 'unresolved'
                    or edge.get('to') is not None or not isinstance(path, str)
                    or not re.fullmatch(r'\$\{[^{}\r\n]+\}(?:/[^\r\n]*)?', path)):
                continue
            if projected is document:
                projected = copy.deepcopy(document)
            projected['edges'][index]['http_call']['path'] = None
            diagnostics.append({'code': 'HTTP_PATH_SETTING_UNRESOLVED', 'artifact': 'code_flow.json',
                'at': f'/edges/{index}/http_call/path',
                'detail': 'An unresolved call-site setting is not a concrete HTTP path. Field classification continues; the original is unchanged.'})
    validate('flow', projected)

def pointer(document, path):
    if path == '':
        return document
    if not isinstance(path, str) or not path.startswith('/'):
        raise ValueError('Invalid JSON Pointer.')
    value = document
    try:
        for part in path[1:].split('/'):
            part = part.replace('~1', '/').replace('~0', '~')
            if isinstance(value, list):
                if not part.isdecimal() or str(int(part)) != part:
                    raise ValueError('Invalid array index.')
                value = value[int(part)]
            else:
                value = value[part]
        return value
    except (KeyError, IndexError, TypeError) as exc:
        raise ValueError('JSON Pointer does not identify a value: ' + path) from exc

def walk(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from walk(child)

def reference(document, ref):
    base, fragment = urldefrag(ref)
    root = document
    if base:
        matches = [v for v in walk(document) if v.get('$id') == base]
        if len(matches) != 1:
            raise ValueError('Code artifacts must contain their referenced definitions: ' + ref)
        root = matches[0]
    fragment = unquote(fragment)
    if not fragment or fragment.startswith('/'):
        return pointer(root, fragment)
    matches = [v for v in walk(root) if v.get('$anchor') == fragment]
    if len(matches) != 1:
        raise ValueError('Unresolved or ambiguous schema anchor: ' + ref)
    return matches[0]

def object_value(value, document, seen=()):
    """Resolve an OpenAPI Reference Object while preserving its local annotations."""
    if not isinstance(value, dict) or '$ref' not in value:
        return value
    ref = value['$ref']
    if ref in seen:
        raise ValueError('Circular OpenAPI object reference: ' + ref)
    target = object_value(reference(document, ref), document, (*seen, ref))
    return {**target, **{k: v for k, v in value.items() if k != '$ref'}}

def refs(value, schema=False):
    """Visit references, not example/default data or properties whose literal name is '$ref'."""
    if not isinstance(value, dict):
        if isinstance(value, list):
            for item in value:
                yield from refs(item, schema)
        return
    if isinstance(value.get('$ref'), str):
        yield value['$ref']
    for key, child in value.items():
        if schema:
            if key in ('properties', 'patternProperties', '$defs', 'dependentSchemas') and isinstance(child, dict):
                for item in child.values():
                    yield from refs(item, True)
            elif key in ('items', 'contains', 'additionalProperties', 'unevaluatedProperties', 'unevaluatedItems',
                         'propertyNames', 'not', 'if', 'then', 'else', 'contentSchema', 'allOf', 'anyOf', 'oneOf', 'prefixItems'):
                yield from refs(child, True)
        elif key == 'schemas' and isinstance(child, dict):
            for item in child.values():
                yield from refs(item, True)
        elif key == 'schema':
            yield from refs(child, True)
        elif key not in ('example', 'examples', 'default', 'enum', 'const', '$ref'):
            yield from refs(child)

def issue_locations(document, scan, *, flow_diagnostics=None, spec_diagnostics=None, artifact=None):
    for index, issue in enumerate(scan['issues']):
        try:
            pointer(document, issue['at'])
        except ValueError:
            if spec_diagnostics is not None:
                spec_diagnostics.append({'code': 'INPUT_DIAGNOSTIC_LOCATION_INVALID',
                    'artifact': artifact, 'at': f'/x-sade/scan/issues/{index}/at',
                    'target_pointer': issue['at'], 'error_type': 'ValueError', 'function': 'issue_locations',
                    'detail': 'A generated OpenAPI diagnostic points to a missing declaration; field classification continues.'})
                continue
            # Optional DB detail and an unmatched target API are not field-classification inputs. Preserve the
            # producer defect without accepting broken node/API/schema references.
            match = re.fullmatch(r'/edges/(0|[1-9][0-9]*)/database/(query|entity_type|repository_call)', issue['at'])
            target = re.fullmatch(r'/edges/(0|[1-9][0-9]*)/target_api', issue['at'])
            if flow_diagnostics is None or (match or target) is None:
                raise
            found = match or target
            edge = document['edges'][int(found[1])] if int(found[1]) < len(document['edges']) else {}
            if match and (edge.get('kind') != 'database_access' or match[2] in edge.get('database', {})):
                raise
            # TARGET_API_UNRESOLVED names the target_api an edge could not be given: an HTTP call (linking.py,
            # spring_boot) or a gateway route (spring_boot links gateway route edges to their target API as well)
            if target and (edge.get('kind') not in ('http_call', 'route') or 'target_api' in edge
                           or issue.get('code') != 'TARGET_API_UNRESOLVED'):
                raise
            flow_diagnostics.append({'code': 'INPUT_DIAGNOSTIC_LOCATION_INVALID',
                'artifact': 'code_flow.json', 'at': f'/scan/issues/{index}/at',
                'detail': 'A diagnostic points to omitted optional database metadata; the original is unchanged.'
                          if match else
                          'A diagnostic points to a target API that was not matched; the original is unchanged.'})

def identity(api):
    return api['service']['name'], api['method'], api['path']

def inventory_semantics(document):
    issue_locations(document, document['scan'])
    known = set()
    for api in document['apis']:
        if api['method'] is not None and api['path'] is not None:
            key = json.dumps(api, sort_keys=True)
            if key in known:
                raise ValueError('Duplicate identical code API declaration: ' + repr(identity(api)))
            known.add(key)
    # The Inventory is a data document; its own $defs are not validation-schema definitions.
    for ref in refs({'schema': {'properties': document.get('$defs', {})}}):
        reference(document, ref)
    for api in document['apis']:
        for ref in refs(api):
            reference(document, ref)
        request = api['fields']['request']
        parameters = [(p['in'], p['name'].lower() if p['in'] == 'header' else p['name'])
                      for p in request['parameters'] or []]
        if len(parameters) != len(set(parameters)):
            raise ValueError('Duplicate request parameter in one API.')
        # A status is not a response occurrence ID. Different branches may
        # return the same status, including several unresolved (null) statuses.
        responses = [json.dumps(r, sort_keys=True) for r in api['fields']['responses'] or []]
        if len(responses) != len(set(responses)):
            raise ValueError('Duplicate identical response in one API.')
        for response in api['fields']['responses'] or []:
            headers = [h['name'] for h in response['headers'] or []]
            if len(headers) != len(set(headers)):
                raise ValueError('Duplicate header in one response.')
        bodies = [request['body']] + [r['body'] for r in api['fields']['responses'] or []]
        for body in bodies:
            media = [m['media_type'] for m in body.get('content', [])]
            if len(media) != len(set(media)):
                raise ValueError('Duplicate body media type in one response/request context.')

def same_scan(inventory, document, metadata=None):
    meta = metadata or document
    if meta['scan']['id'] != inventory['scan']['id'] or meta['repo'] != inventory['repo']:
        raise ValueError('Code artifacts refer to different scans, repositories or code versions.')

def flow_semantics(document, inventory=None, *, diagnostics=None):
    issue_locations(document, document['scan'], flow_diagnostics=diagnostics)
    nodes = document['nodes']
    names = [n['name'] for n in nodes.values() if n['kind'] == 'service']
    if len(names) != len(set(names)):
        raise ValueError('Duplicate service names make Flow API references ambiguous.')
    apis = {identity(a) for a in inventory['apis']} if inventory else None
    def api_ref(node_key, api):
        node = nodes[node_key]
        if node['kind'] != 'service':
            raise ValueError('An API reference must target a service node.')
        if apis is not None and (node['name'], api['method'], api['path']) not in apis:
            raise ValueError('Flow API reference is missing from the Inventory.')
    for index, edge in enumerate(document['edges']):
        if edge['from'] not in nodes or nodes[edge['from']]['kind'] != 'service':
            raise ValueError('Flow source must reference a declared service node.')
        if edge['to'] is not None:
            if edge['to'] not in nodes:
                raise ValueError('Flow target node does not exist.')
            if edge['kind'] == 'database_access' and nodes[edge['to']]['kind'] != 'database':
                raise ValueError('Database access must target a database node.')
            if edge['kind'] != 'database_access' and nodes[edge['to']]['kind'] == 'database':
                raise ValueError('An HTTP connection cannot target a database node.')
            if edge.get('target_api'):
                # An Inventory reference can equal the call-site method/path.
                # Its validity depends on the target service, not redundancy.
                api_ref(edge['to'], edge['target_api'])
        elif not any(i['at'] == f'/edges/{index}' or i['at'].startswith(f'/edges/{index}/') for i in document['scan']['issues']):
            raise ValueError('An unresolved destination must have an issue identifying that edge.')
        if edge.get('entry_api'):
            api_ref(edge['from'], edge['entry_api'])
        forwarding = (edge.get('http_call') or {}).get('forwarding')
        if forwarding:
            ref = forwarding.get('receiver') or forwarding.get('receiver_candidate')
            if ref:
                service = forwarding['service']
                if service not in names:
                    raise ValueError('Logical receiver must reference a declared service.')
                if apis is not None and (service, ref['method'], ref['path']) not in apis:
                    raise ValueError('Logical receiver API reference is missing from the Inventory.')
        targets = [c['to'] for c in edge.get('target_candidates', [])]
        if len(set(targets)) != len(targets):
            raise ValueError('A target node occurs more than once in the candidate list.')
        for candidate in edge.get('target_candidates', []):
            if candidate['to'] not in nodes:
                raise ValueError('Flow candidate node does not exist.')
            if edge['kind'] == 'database_access' and nodes[candidate['to']]['kind'] != 'database':
                raise ValueError('A database candidate must be a database node.')
            if edge['kind'] != 'database_access' and nodes[candidate['to']]['kind'] == 'database':
                raise ValueError('An HTTP candidate cannot be a database node.')
            if candidate.get('target_api'):
                api_ref(candidate['to'], candidate['target_api'])
    if inventory:
        same_scan(inventory, document)

def analysis_unresolved(spec, code, *objects):
    """Issue locations identify existing declaration objects, not omitted OpenAPI keywords."""
    targets = []
    for value in objects:
        seen = set()
        while isinstance(value, dict) and '$ref' in value:
            ref = value['$ref']
            if ref in seen:
                break
            seen.add(ref)
            value = reference(spec, ref)
        targets.append(value)
    for issue in spec.get('x-sade', {}).get('scan', {}).get('issues', []):
        if issue['code'] != code:
            continue
        try:
            if any(pointer(spec, issue['at']) is value for value in targets):
                return True
        except ValueError:
            # issue_locations reports orphaned generated diagnostics in analysis mode.
            continue
    return False

def spec_analysis_semantics(spec):
    """Keep OpenAPI defaults separate from uncertainty in generated Code declarations."""
    components = spec.get('components', {})
    parameters = list(components.get('parameters', {}).values())
    bodies = list(components.get('requestBodies', {}).values())
    security_scopes = [spec]
    for path, raw_item in spec.get('paths', {}).items():
        if not path.startswith('/'):
            continue
        item = object_value(raw_item, spec)
        parameters.extend(item.get('parameters', []))
        for method, op in item.items():
            if method.upper() not in METHODS:
                continue
            security_scopes.append(op)
            parameters.extend(op.get('parameters', []))
            if 'requestBody' in op:
                bodies.append(op['requestBody'])
            if 'responses' not in op and not analysis_unresolved(spec, 'RESPONSES_UNRESOLVED', op):
                raise ValueError('Omitted generated responses require RESPONSES_UNRESOLVED at the operation.')
            if 'security' not in op and 'security' not in spec and not analysis_unresolved(spec, 'SECURITY_UNRESOLVED', op, spec):
                raise ValueError('Unknown generated security requires SECURITY_UNRESOLVED; confirmed open APIs use security: [].')
            if not any('servers' in scope for scope in (op, item, spec)) and not analysis_unresolved(spec, 'SERVERS_UNRESOLVED', op, raw_item, spec):
                raise ValueError('Omitted generated servers require SERVERS_UNRESOLVED; the OpenAPI default is not an observed host.')
    for raw in parameters + bodies:
        declaration = object_value(raw, spec)
        unknown = analysis_unresolved(spec, 'REQUIRED_UNRESOLVED', raw)
        if 'required' in declaration and unknown:
            raise ValueError('REQUIRED_UNRESOLVED contradicts an explicit required value.')
        if 'required' not in declaration and not unknown:
            raise ValueError('Omitted generated required needs REQUIRED_UNRESOLVED at its Parameter or Request Body object.')
    for scope in security_scopes:
        for requirement in scope.get('security', []):
            if any(name not in components.get('securitySchemes', {}) for name in requirement):
                raise ValueError('Security requirements must reference a declared security scheme.')
    for issue in spec['x-sade']['scan']['issues']:
        try:
            target = pointer(spec, issue['at'])
        except ValueError:
            continue  # The location has already been checked by issue_locations.
        keyword = {'SECURITY_UNRESOLVED': 'security', 'SERVERS_UNRESOLVED': 'servers',
                   'RESPONSES_UNRESOLVED': 'responses'}.get(issue['code'])
        if keyword and (not isinstance(target, dict) or keyword in target):
            raise ValueError(issue['code'] + ' must point to an object with that declaration omitted.')

def spec_semantics(spec, inventory, service, *, diagnostics=None):
    validate('openapi', spec)
    same_scan(inventory, spec, spec['x-sade'])
    if spec['info']['title'] != service or spec['info']['version'] != inventory['scan']['id']:
        raise ValueError('Generated OpenAPI service/version does not match its code scan.')
    issue_locations(spec, spec['x-sade']['scan'], spec_diagnostics=diagnostics,
                    artifact='OpenAPI/' + service + '.json')
    for ref in refs(spec):
        reference(spec, ref)
    spec_analysis_semantics(spec)
    known = {identity(a) for a in inventory['apis']}
    ids, shapes = set(), {}
    for path, item in spec.get('paths', {}).items():
        if path.startswith('x-'):
            continue
        item = object_value(item, spec)
        shape = re.sub(r'\{[^{}]+\}', '{}', path)
        methods = {method.upper() for method in item if method.upper() in METHODS}
        if shape in shapes:
            # OAS forbids these Path Items even across different verbs. Field
            # classification can keep disjoint operations and their evidence
            # separate, without repairing or declaring the original conformant.
            if diagnostics is None or shapes[shape] & methods:
                raise ValueError('Generated OpenAPI contains duplicate templated paths.')
            diagnostics.append({'code': 'GENERATED_PATH_TEMPLATE_DUPLICATE',
                'artifact': 'OpenAPI/' + service + '.json', 'at': '/paths/' + escaped(path),
                'detail': 'Equivalent templates have disjoint HTTP methods; operations remain separate. The OpenAPI document is nonconformant.'})
        shapes.setdefault(shape, set()).update(methods)
        for method, op in item.items():
            if method.upper() not in METHODS:
                continue
            key = service, method.upper(), op.get('x-sade-inventory-path', path)
            if key not in known:
                raise ValueError('Generated OpenAPI operation has no matching Inventory API: ' + repr(key))
            if op.get('operationId'):
                if op['operationId'] in ids:
                    raise ValueError('Duplicate generated OpenAPI operationId.')
                ids.add(op['operationId'])


def validate_uploaded_spec(spec, logical_id, original_bytes):
    """Validate an uploaded document without code-scan identity assumptions."""
    validate('openapi', spec)
    meta = spec['x-sade']
    if meta['source_type'] != 'spec' or meta['spec']['id'] != str(logical_id):
        raise ValueError('Uploaded OpenAPI spec identity does not match')
    if meta['spec']['sha256'] != hashlib.sha256(original_bytes).hexdigest():
        raise ValueError('Uploaded OpenAPI original SHA-256 does not match')
    for ref in refs(spec):
        reference(spec, ref)
    schema_extensions(spec)


def escaped(value):
    return str(value).replace("~", "~0").replace("/", "~1")


def read_json(path):
    """Reject duplicate keys instead of silently discarding nodes/definitions."""
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate JSON object key: " + key)
            result[key] = value
        return result
    path = Path(path)
    return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Non-finite JSON number")))


def covered(scan, at):
    return any(i["at"] == "" or at == i["at"] or at.startswith(i["at"] + "/")
               for i in scan["issues"])


def require_issue(document, scan, at):
    if not covered(scan, at):
        raise ValueError("Unresolved declaration requires a covering issue at " + at)


def schema_extensions(document):
    """Supplement the frozen OAS response-key pattern without altering its schema.

    Walk schema positions only: properties named like keywords and example values
    must not be treated as extension declarations.
    """
    constraints = {
        "x-sade-unknown": {"unresolved"},
        "x-sade-input-name-matching": {"go-json-v1-ascii", "unknown", "unknown-third-party-decoder"},
    }
    def visit(value, schema=False):
        if isinstance(value, list):
            for item in value:
                visit(item, schema)
            return
        if not isinstance(value, dict):
            return
        if schema:
            for key, allowed in constraints.items():
                if key in value and (not isinstance(value[key], str) or value[key] not in allowed):
                    raise ValueError("Invalid OpenAPI extension: " + key)
            if "x-sade-custom-json-unmarshal" in value and value["x-sade-custom-json-unmarshal"] is not True:
                raise ValueError("Invalid custom unmarshal extension")
            for key in ("properties", "patternProperties", "$defs", "dependentSchemas"):
                for child in value.get(key, {}).values():
                    visit(child, True)
            for key in ("items", "additionalProperties", "allOf", "anyOf", "oneOf", "prefixItems",
                        "contains", "not", "if", "then", "else", "propertyNames",
                        "unevaluatedProperties", "unevaluatedItems", "contentSchema"):
                if key in value:
                    visit(value[key], True)
        else:
            for key, child in value.items():
                if key == "schemas":
                    for node in child.values():
                        visit(node, True)
                elif key == "schema":
                    visit(child, True)
                elif key not in ("example", "examples", "default", "enum", "const"):
                    visit(child)
    visit(document)


def validate_bundle(bundle, *, diagnostics=None):
    if not isinstance(bundle, dict) or set(bundle) != {"inventory", "flow", "openapi"}:
        raise ValueError("Expected inventory, flow and service-keyed openapi")
    inv, flow, specs = bundle["inventory"], bundle["flow"], bundle["openapi"]
    validate("inventory", inv)
    inventory_semantics(inv)
    validate_flow(flow, diagnostics)
    flow_semantics(flow, inv, diagnostics=diagnostics)
    if not isinstance(specs, dict):
        raise ValueError("openapi must be an object keyed by service name")
    services = {a["service"]["name"] for a in inv["apis"]}
    services.update(n["name"] for n in flow["nodes"].values() if n["kind"] == "service")
    for service, spec in specs.items():
        if service not in services:
            raise ValueError("OpenAPI has no declared service")
        spec_semantics(spec, inv, service, diagnostics=diagnostics)
        schema_extensions(spec)
    # Failed scans can have no generated documents; failure remains explicit.
    if inv["scan"]["status"] != "failed":
        missing = {a["service"]["name"] for a in inv["apis"] if a["method"] in METHODS
                   and a["path"] is not None} - set(specs)
        if missing:
            raise ValueError("Missing generated OpenAPI for services: " + repr(sorted(missing)))
    for index, edge in enumerate(flow["edges"]):
        for key, value in edge.get("route", {}).items():
            if value is None:
                require_issue(flow, flow["scan"], f"/edges/{index}/route/{key}")
    def unknowns(value, at=""):
        if isinstance(value, dict):
            if value.get("state") == "unresolved":
                require_issue(inv, inv["scan"], at)
            for key, child in value.items():
                if child is None:
                    location = at + "/" + escaped(key)
                    if not re.fullmatch(r"/apis/\d+/code/(first_change|last_change)(/author_login)?", location):
                        require_issue(inv, inv["scan"], location)
                else:
                    unknowns(child, at + "/" + escaped(key))
        elif isinstance(value, list):
            for i, child in enumerate(value):
                unknowns(child, at + "/" + str(i))
    unknowns(inv)
    return bundle
