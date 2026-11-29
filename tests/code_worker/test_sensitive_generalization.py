"""P1 counterexamples: equivalent configuration and explicit local evidence."""
import copy

import pytest

from sade_code_worker.analysis.sensitive.pipeline import analyze
from sade_code_worker.analysis.sensitive.types import TYPES
from .test_sensitive_context import decision, labels
from .test_sensitive_boundaries import sample_bundle


def saved_rule(kind, names=None, **scope):
    return {'rules': [{'id': 'builtin:' + kind, 'type': kind, 'mode': 'builtin',
        'names': list(TYPES[kind]['aliases'] if names is None else names),
        'enabled': True, 'api': '*', 'location': 'any', **scope}]}


@pytest.mark.parametrize('tokens,peers,kind', [
    (('contactName',), ('contactName',), 'name'),
    (('newPassword',), ('newPassword',), 'password'),
    (('billingPhoneNumber',), ('billingPhoneNumber',), 'phone'),
    (('user', 'city'), ('city', 'street', 'postalCode'), 'address'),
])
@pytest.mark.parametrize('representation', ['same', 'normalized', 'scope', 'extra_alias'])
def test_semantically_equivalent_rule_configuration_preserves_default_decisions(tokens, peers, kind, representation):
    names = TYPES[kind]['aliases']
    scope = {}
    if representation == 'normalized':
        names = [n.upper().replace('_', '-') for n in reversed(names)]
    elif representation == 'scope':
        scope = {'api': 'arbitrary::POST /arbitrary', 'location': 'response.body'}
    elif representation == 'extra_alias':
        names = [*names, 'another_exact_field']
    expected = labels(decision(tokens, peers))
    assert kind in expected
    assert labels(decision(tokens, peers, cfg=saved_rule(kind, names, **scope))) == expected


def test_scope_disable_and_real_alias_restriction_still_apply():
    assert not labels(decision(('newPassword',), cfg=saved_rule('password', enabled=False)))
    assert not labels(decision(('newPassword',), cfg=saved_rule('password', api='other::*')))
    assert not labels(decision(('newPassword',), cfg=saved_rule('password', names=['pin'])))
    assert labels(decision(('pin',), cfg=saved_rule('password', names=['pin']))) == {'password'}


@pytest.mark.parametrize('personal_evidence', ['dateOfBirth', 'firstName', 'lastName', 'rrn'])
def test_separate_contact_never_erases_direct_person_evidence(personal_evidence):
    peers = ('name', personal_evidence, 'contactName', 'street', 'city', 'postalCode')
    assert labels(decision(('name',), peers)) == {'name'}
    assert labels(decision(('city',), peers)) == {'address'}
    assert labels(decision(('contactName',), peers)) == {'name'}


def test_contact_role_does_not_identify_the_containing_record_as_a_person_or_business():
    peers = ('contactName', 'street', 'city', 'postalCode')
    for extra in ((), ('name',)):
        result = decision(('city',), peers + extra)
        assert result['state'] == 'unresolved'
        assert not labels(result)
    assert labels(decision(('contactName',), peers)) == {'name'}


@pytest.mark.parametrize('key,schema', [
    ('requiresPassword', {'type': 'string'}),
    ('hasPassword', {'type': 'string'}),
    ('supportsPassword', {'type': 'string'}),
    ('resetPassword', {'type': 'string', 'format': 'uri'}),
    ('newPassword', {'type': 'string', 'format': 'uri'}),
    ('oldPassword', {'type': 'boolean'}),
])
def test_password_related_metadata_is_not_a_password(key, schema):
    assert 'password' not in labels(decision((key,), (key,), schema=schema))


@pytest.mark.parametrize('key', ['newPassword', 'oldPwd', 'currentPasswd', 'confirmPassword', 'temporaryPassword'])
def test_explicit_password_lifecycle_fields_remain_supported(key):
    assert labels(decision((key,), (key,))) == {'password'}


@pytest.mark.parametrize('key', ['databasePassword', 'unifiedPassword'])
def test_unclassified_password_modifier_can_be_resolved_with_explicit_configuration(key):
    assert decision((key,))['state'] == 'unresolved'
    assert labels(decision((key,), cfg={'aliases': [{'type': 'password', 'key': key}]})) == {'password'}


@pytest.mark.parametrize('owner,peers', [
    ('user', ('token', 'username', 'email')),
    ('page', ('token', 'username', 'email', 'next')),
    ('pagination', ('token', 'tokenType', 'next')),
    ('passwordReset', ('token', 'username', 'email')),
    ('authentication', ('token',)),
    ('service', ('token',)),
    ('product', ('token',)),
])
def test_unqualified_token_never_gets_an_access_role_from_neighbor_names(owner, peers):
    result = decision((owner, 'token'), peers)
    assert result['state'] == 'unresolved'
    assert not labels(result)


def test_explicit_token_declarations_and_approved_configuration_resolve_role():
    assert labels(decision(('accessToken',))) == {'access_token'}
    assert labels(decision(('refreshToken',))) == {'refresh_token'}
    assert labels(decision(('user', 'token'), cfg={'aliases': [{'type': 'access_token', 'key': 'token'}]})) == {'access_token'}
    assert labels(decision(('user', 'token'), cfg={'bindings': [{'type': 'access_token', 'path': '$.user.token'}]})) == {'access_token'}
    assert decision(('token',), cfg={'enabled_types': ['email']})['state'] == 'no_match'


def classified_body(props, cfg=None):
    bundle = sample_bundle()
    bundle['inventory']['apis'][0]['fields']['request']['body'] = {'content': [{
        'media_type': 'application/json', 'schema': {'type': 'object', 'properties': props}}]}
    original = copy.deepcopy(bundle)
    report, _ = analyze(bundle, cfg or {}, '2026-11-09T00:00:00Z')
    assert bundle == original
    fields = {f['target']['path'][-1]['property']: f for f in report['fields']
        if f['target']['location'] == 'request.body' and f['target']['path']}
    return report, fields


def test_review_counterexamples_pass_through_actual_pipeline():
    props = {'newPassword': {'type': 'string'}, 'name': {'type': 'string'},
        'dateOfBirth': {'type': 'string'}, 'contactName': {'type': 'string'},
        'resetPassword': {'type': 'string', 'format': 'uri'}, 'requiresPassword': {'type': 'string'},
        'token': {'type': 'string'}, 'username': {'type': 'string'}, 'email': {'type': 'string'}}
    report, fields = classified_body(props)
    _, saved = classified_body(props, saved_rule('password'))
    assert labels(fields['newPassword']) == labels(saved['newPassword']) == {'password'}
    assert labels(fields['name']) == {'name'}
    assert 'password' not in labels(fields['resetPassword'])
    assert 'password' not in labels(fields['requiresPassword'])
    assert fields['token']['state'] == 'unresolved'
    assert report['status'] == 'partial'
    assert any(i['code'] == 'FIELD_CONTEXT_UNRESOLVED' for i in report['issues'])
    assert not any(i['code'] == 'FIELD_NAME_UNSUPPORTED' for i in report['issues'])
