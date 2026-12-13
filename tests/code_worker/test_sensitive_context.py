"""Local declaration semantics, independent of repositories and API names."""
import copy
from datetime import date

import pytest

from sade_code_worker.analysis.sensitive.extraction import Declaration
from sade_code_worker.analysis.sensitive.rules import classify, validate_config
from sade_code_worker.analysis.sensitive.types import TYPES
from sade_code_worker.analysis.sensitive.pipeline import analyze, _for_storage
from sade_analysis_worker.mapping.build import build_results
from sade_analysis_worker.mapping.model import MappingInputs
from .test_sensitive_boundaries import sample_bundle


def decision(tokens, peers=(), *, cfg=None, schema=None, unresolved=False):
    declaration = Declaration(
        {'api': {'service': 'arbitrary', 'method': 'POST', 'path': '/arbitrary'},
         'location': 'response.body', 'path': [{'property': t} if isinstance(t, str)
            else {'items': True} for t in tokens], 'inventory_at': '/apis/0',
         'schema_at': '/$defs/Anything/properties/field'},
        schema if schema is not None else {'type': 'string'}, [{'artifact': 'code_inventory.json',
            'at': '/$defs/Anything/properties/field', 'via': []}],
        tokens, peers, unresolved)
    before = copy.deepcopy(declaration)
    result = classify(declaration, validate_config(cfg or {}), date(2026, 11, 9))
    assert declaration == before
    return result


def labels(result):
    return {m['type_id'] for m in result['matches'] if not m['excluded']} if result['state'] == 'detected' else set()


def test_user_root_name_in_fastapi_inventory_and_uploaded_openapi():
    from sade_code_worker.github_source_reader import SourceSnapshot
    from sade_code_worker.scan import scan_snapshot
    from sade_code_worker.analysis.sensitive.uploaded import analyze_uploaded_spec

    files = {'requirements.txt': 'fastapi\npydantic\n', 'main.py': '''
from fastapi import FastAPI
from pydantic import BaseModel
app = FastAPI()
class UserSummary(BaseModel):
    user_id: str
    name: str
    email: str
@app.get("/api/v1/users", response_model=list[UserSummary])
def users():
    return []
@app.get("/api/v1/users/{user_id}", response_model=UserSummary)
def user(user_id: str):
    pass
@app.post("/api/v1/users", response_model=UserSummary)
def create(user: UserSummary):
    return user
'''}
    artifacts = scan_snapshot(SourceSnapshot('example/service', 'https://github.com/example/service',
        'a' * 40, None, files), 'root-names')
    docs = {k[8:-5]: v for k, v in artifacts.items() if k.startswith('OpenAPI/')}
    bundle = dict(inventory=artifacts['code_inventory.json'], flow=artifacts['code_flow.json'], openapi=docs)
    instant = '2026-11-09T00:00:00Z'
    code, _ = analyze(bundle, {}, instant)
    spec = copy.deepcopy(next(iter(docs.values())))
    spec.pop('x-sade')
    uploaded, _, _ = analyze_uploaded_spec(dict(document=spec, service='example', original_bytes=None), {}, instant)
    expected = {('GET', '/api/v1/users', 'response.body'), ('GET', '/api/v1/users/{user_id}', 'response.body'),
                ('POST', '/api/v1/users', 'request.body'), ('POST', '/api/v1/users', 'response.body')}
    for report in (code, uploaded):
        assert {(r['target']['api']['method'], r['target']['api']['path'], r['target']['location'])
                for r in report['fields'] if r['target']['path'][-1:] == [{'property': 'name'}]
                and 'name' in labels(r)} == expected


@pytest.mark.parametrize('route,model,status,expected', [
    ('/directory', 'UserSummary', '200', True),
    ('/directory', 'CustomerDTO', '200', True),
    ('/customers/{id}', None, '200', True),
    ('/users/{id}/orders', None, '200', False),
    ('/users/{id}', 'UserPreferences', '200', False),
    ('/users/{id}', 'Company', '200', False),
    ('/users', None, '404', False),
    ('/companies', None, '200', False),
])
def test_root_name_uses_its_object_model_or_final_resource_only(route, model, status, expected):
    from sade_code_worker.analysis.sensitive.extraction import extract_uploaded_spec

    text = {'type': 'string'}
    record = {'type': 'object', 'properties': {
        'name': {'$ref': '#/components/schemas/Text'}, 'email': text, 'phone': text,
        'preferences': {'type': 'object', 'properties': {'name': text}},
    }}
    definitions = {'Text': text}
    if model:
        definitions[model] = record
        record = {'$ref': '#/components/schemas/' + model}
    body = {'type': 'array', 'items': record}
    responses = {status: {'content': {'application/json': {'schema': body}},
                          'headers': {'name': {'schema': text}}}}
    doc = {'components': {'schemas': definitions}, 'paths': {route: {'get': {'responses': responses}}}}
    cfg = validate_config({})
    names = {(d.target['location'], d.tokens): 'name' in labels(classify(d, cfg, date(2026, 11, 9)))
             for d in extract_uploaded_spec(doc, 'example').fields if d.tokens[-1:] == ('name',)}
    assert names == {('response.body', (0, 'name')): expected,
                     ('response.body', (0, 'preferences', 'name')): False,
                     ('response.header', ('name',)): False}


@pytest.mark.parametrize('owner', ['posts', 'badges', 'tags', 'roles', 'permissions',
    'favorites', 'sections', 'arbitraryBusinessObjects'])
def test_person_ancestor_does_not_name_descendant_business_objects(owner):
    assert 'name' not in labels(decision(('user', owner, 0, 'name'), ('id', 'name')))


@pytest.mark.parametrize('tokens,peers', [
    (('user', 'name'), ('name',)),
    (('user', 'contacts', 0, 'name'), ('name',)),
    (('arbitrary', 'name'), ('name', 'firstName')),
    (('user', 'connections', 0, 'name'), ('name', 'dateOfBirth')),
    (('contactName',), ('contactName', 'phone')),
    (('recipientName',), ('recipientName',)),
])
def test_person_name_requires_direct_role_or_local_contact_evidence(tokens, peers):
    assert 'name' in labels(decision(tokens, peers))


@pytest.mark.parametrize('field', ['addressLine1', 'addressLine2', 'city', 'zipCode',
    'districtName', 'stateOrProvinceName', 'countryName'])
def test_postal_components_require_local_postal_structure(field):
    result = decision(('user', field), ('contactName', 'addressLine1', 'addressLine2', 'city', 'zipCode', 'phone'))
    assert 'address' in labels(result)
    assert 'POSTAL_ADDRESS_CONTEXT' in next(m['reasons'] for m in result['matches'] if m['type_id'] == 'address')


@pytest.mark.parametrize('field', ['city', 'zipCode', 'countryName', 'districtName', 'countryId', 'districtId'])
def test_geography_and_identifiers_alone_are_not_postal_addresses(field):
    assert 'address' not in labels(decision((field,), (field, 'id', 'name')))


def test_business_ancestor_does_not_hide_nested_contact_address():
    assert 'address' in labels(decision(('order', 'delivery', 'city'), ('dateOfBirth', 'contactName', 'city', 'street', 'postalCode')))
    assert 'address' not in labels(decision(('product', 'city'), ('city', 'addressLine1')))


def test_business_contact_details_do_not_prove_person_name_or_residential_address():
    peers = ('name', 'email', 'phone', 'addressLine1', 'addressLine2', 'city', 'zipCode')
    for key in ('name', 'addressLine1', 'addressLine2', 'city', 'zipCode'):
        assert not labels(decision((key,), peers))
    assert 'email' in labels(decision(('email',), peers))
    assert 'phone' in labels(decision(('phone',), peers))


def test_separate_contact_does_not_decide_containing_records_role():
    peers = ('name', 'contactName', 'phone', 'addressLine1', 'city', 'zipCode')
    assert labels(decision(('contactName',), peers)) == {'name'}
    for key in ('name', 'addressLine1', 'city', 'zipCode'):
        result = decision((key,), peers)
        assert result['state'] == 'unresolved'
        assert not labels(result)


@pytest.mark.parametrize('field,kind', [
    ('billingPhoneNumber', 'phone'), ('recipientPhone', 'phone'), ('homeTelephone', 'phone'),
    ('oldPassword', 'password'), ('newPwd', 'password'), ('confirmPassword', 'password')])
def test_qualified_fields_reuse_existing_types(field, kind):
    assert kind in labels(decision((field,), (field,)))


@pytest.mark.parametrize('field', ['oldPassword', 'passwordPolicy', 'hasPassword', 'phoneEnabled'])
def test_flags_and_policy_metadata_are_not_new_qualified_matches(field):
    assert not labels(decision((field,), (field,), schema={'type': 'boolean'}))


@pytest.mark.parametrize('tokens,peers', [
    (('user', 'token'), ('token', 'username', 'email')),
    (('token',), ('token', 'tokenType', 'expiresIn')),
    (('token',), ('token', 'refreshToken')),
    (('authentication', 'token'), ('token',)),
])
def test_generic_token_role_is_not_defined_by_local_neighbor_names(tokens, peers):
    result = decision(tokens, peers)
    assert not labels(result)
    assert result['state'] == 'unresolved'


@pytest.mark.parametrize('tokens,peers', [
    (('token',), ('token',)),
    (('user', 'posts', 0, 'token'), ('token', 'title')),
    (('page', 'token'), ('token', 'next', 'expiresIn')),
    (('token',), ('token', 'id', 'expDays')),
    (('accessKey',), ('accessKey', 'name')),
])
def test_ambiguous_tokens_and_access_keys_are_not_guessed(tokens, peers):
    assert not labels(decision(tokens, peers))


def test_configured_names_bindings_exceptions_and_enabled_types_remain_authoritative():
    assert 'password' not in labels(decision(('newPassword',), cfg={'enabled_types': ['email']}))
    assert 'password' not in labels(decision(('newPassword',), cfg={'rules': [{
        'id': 'builtin:password', 'type': 'password', 'mode': 'builtin', 'names': ['pin']}]}))
    assert labels(decision(('pin',), cfg={'aliases': [{'type': 'password', 'key': 'pin'}]})) == {'password'}
    assert labels(decision(('user', 'posts', 0, 'name'), cfg={'bindings': [{
        'type': 'name', 'path': '$.user.posts[*].name'}]})) == {'name'}
    result = decision(('contactName',), cfg={'exceptions': [{'type': 'name',
        'api': '*', 'path': '$.contactName', 'reason': 'approved non-person field', 'expires': '2099-01-01'}]})
    assert result['state'] == 'excluded'
    assert not labels(decision(('contactName',), unresolved=True))
    assert len(TYPES) == 19


def saved(*custom_rules):
    """The code-worker config a Data Types save makes from the screen's custom rules."""
    from sade_common.sensitive import code_worker_config
    from sade_code_worker.analysis.sensitive.types import TYPES as ALL
    cfg, _ = code_worker_config({"enabled_types": list(ALL), "custom_rules": [
        {"pattern": None, "enabled": True, **rule} for rule in custom_rules]})
    return cfg


@pytest.mark.parametrize('tokens, rule, label', [
    (('email',), {'type_id': 'email', 'mode': 'field', 'names': ['email']}, 'email'),          # also a built-in name
    (('buyer_phone',), {'type_id': 'phone', 'mode': 'field', 'names': ['buyer_phone']}, 'phone'),
    (('data', 0, 'email'), {'type_id': 'email', 'mode': 'field', 'names': ['email']}, 'email'),
])
def test_a_saved_rule_decides_a_field_whose_type_could_not_be_read(tokens, rule, label):
    # A person added this name (for example from the AI's missed-field suggestions): the field is labeled even though
    # its declared value type is unknown, so the label reaches the inventory and Flows after reclassification.
    assert decision(tokens, schema={}, unresolved=True)['state'] == 'unresolved'
    result = decision(tokens, schema={}, unresolved=True, cfg=saved(rule))
    assert result['state'] == 'detected' and labels(result) == {label}


def test_a_saved_rule_for_another_name_leaves_an_unread_field_unresolved():
    result = decision(('email',), schema={}, unresolved=True,
                      cfg=saved({'type_id': 'phone', 'mode': 'field', 'names': ['buyer_phone']}))
    assert result['state'] == 'unresolved' and not labels(result)


@pytest.mark.parametrize('tokens', [('item', 'name'), ('product', 'name'), ('name',)])
def test_a_saved_name_rule_is_reported_where_the_builtin_name_is_not(tokens):
    # ItemRequest.name, a product's name: the built-in `name` needs a person around it; a saved rule does not
    assert 'name' not in labels(decision(tokens))
    result = decision(tokens, cfg=saved({'type_id': 'name', 'mode': 'field', 'names': ['name']}))
    assert labels(result) == {'name'}
    assert 'USER_RULE' in next(m for m in result['matches'] if m['type_id'] == 'name')['reasons']


def test_a_name_added_to_a_builtin_rule_is_reported_and_the_bundled_names_keep_their_context():
    from sade_common.sensitive import code_worker_config, field_names
    names = [*field_names('name'), 'title']
    cfg, _ = code_worker_config({'builtin_overrides': {'builtin:name:field': {'names': names}}})
    assert labels(decision(('product', 'title'), cfg=cfg)) == {'name'}
    assert 'name' not in labels(decision(('product', 'name'), cfg=cfg))     # a bundled name: context still applies
    default = decision(('user', 'name'))
    assert labels(default) == {'name'} and 'USER_RULE' not in default['matches'][0]['reasons']


def test_context_decisions_keep_source_paths_and_reach_mapper_without_business_names():
    bundle = sample_bundle()
    bundle['inventory'].setdefault('$defs', {})['Shared'] = {'type': 'object',
        'properties': {'name': {'type': 'string'}}}
    schema = {'type': 'object', 'properties': {
        'profile': {'$ref': '#/$defs/Shared'},
        'user': {'type': 'object', 'properties': {
            'items': {'type': 'array', 'items': {'$ref': '#/$defs/Shared'}}}},
        'delivery': {'type': 'object', 'properties': {k: {'type': 'string'}
            for k in ('dateOfBirth', 'contactName', 'city', 'street', 'postalCode', 'billingPhoneNumber')}},
        'newPassword': {'type': 'string'}}}
    bundle['inventory']['apis'][0]['fields']['request']['body'] = {
        'content': [{'media_type': 'application/json', 'schema': schema}]}
    original = copy.deepcopy(bundle)
    report, _ = analyze(bundle, {}, '2026-11-09T00:00:00Z')
    payload = _for_storage(bundle, report)
    assert bundle == original
    def found(path):
        return next(p for p in payload if p['field_path'] == path and p['direction'] == 'request')
    assert found(['profile', 'name'])['labels'] == ['name']
    assert not found(['user', 'items', '[]', 'name'])['labels']
    assert found(['delivery', 'city'])['labels'] == ['address']
    assert found(['delivery', 'contactName'])['labels'] == ['name']
    assert found(['delivery', 'billingPhoneNumber'])['labels'] == ['phone']
    assert found(['newPassword'])['labels'] == ['password']
    result, _ = build_results(MappingInputs('local-context', code_inventory=bundle['inventory'],
        code_flow=bundle['flow'], code_sensitive=payload))
    assert set(result['sade.apis'][0]['sade.sensitive_labels']) >= {'name', 'address', 'phone', 'password'}


@pytest.mark.parametrize("field,type_id", [
    ("authToken", "access_token"), ("auth_token", "access_token"),
    ("sessionToken", "session_cookie"), ("session_token", "session_cookie"),
])
def test_explicit_credential_token_aliases(field, type_id):
    assert labels(decision((field,))) == {type_id}


def test_token_suffix_alone_is_not_a_credential():
    assert decision(("token",))["state"] == "unresolved"
    for field in ("page_token", "csrfToken", "device_token", "pushToken"):
        assert not labels(decision((field,)))
