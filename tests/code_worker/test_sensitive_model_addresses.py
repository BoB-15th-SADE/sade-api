"""A postal schema belongs to a person only at a source-backed person use site."""
import copy
import json

import pytest

from sade_code_worker.analysis.sensitive.pipeline import analyze
from .test_node_scan import _scan


POSTAL = ('street', 'postalCode', 'city', 'country')


def bundle(owner='Customer', member='address', *, direct=False, mixed=False, shared=False):
    fields = 'street:String,postalCode:String,city:' + ('db.Schema.Types.Mixed' if mixed else 'String') + ',country:String'
    root = fields if direct else member + ":[{type:db.Schema.Types.ObjectId,ref:'Address'}]"
    app = """
const app=require('express')(); const db=require('mongoose');
const Address=db.model('Address',new db.Schema({FIELDS}));
const Entry=db.model('OWNER',new db.Schema({ROOT,password:String},{toJSON:{transform(doc,ret){delete ret.password;}}}));
app.get('/directory',async(req,res)=>res.json(await Entry.find({})POPULATE));
app.post('/raw',(req,res)=>{const {street,postalCode,city,country}=req.body;res.json({ok:true});});
EXTRA
app.listen(3000);
""".replace('FIELDS', fields).replace('OWNER', owner).replace('ROOT', root).replace(
        'POPULATE', '' if direct else ".populate('" + member + "')")
    extra = "const Product=db.model('Product',new db.Schema({address:[{type:db.Schema.Types.ObjectId,ref:'Address'}]}));" \
            "app.get('/catalog',async(req,res)=>res.json(await Product.find({}).populate('address')));"
    artifacts = _scan({'package.json': json.dumps({'name': 'address-context',
        'scripts': {'start': 'node app.js'}, 'dependencies': {'express': '4', 'mongoose': '8'}}),
        'app.js': app.replace('EXTRA', extra if shared else '')})
    return {'inventory': artifacts['code_inventory.json'], 'flow': artifacts['code_flow.json'],
            'openapi': {k[8:-5]: v for k, v in artifacts.items() if k.startswith('OpenAPI/')}}


def report_fields(value, route='/directory', location='response.body'):
    original = copy.deepcopy(value)
    report, _ = analyze(value, {}, '2026-12-11T00:00:00Z')
    assert value == original
    return [f for f in report['fields'] if f['target']['api']['path'] == route
            and f['target']['location'] == location and f['target']['path']
            and f['target']['path'][-1].get('property') in POSTAL]


def address_labels(field):
    return {m['type_id'] for m in field['matches']} if field['state'] == 'detected' else set()


@pytest.mark.parametrize('direct', [False, True])
def test_source_customer_model_decides_direct_or_populated_postal_fields(direct):
    value = bundle(direct=direct)
    fields = report_fields(value)
    assert len(fields) == 4
    inventory_schema = value['inventory']['apis'][0]['fields']['responses'][0]['body']['content'][0]['schema']
    spec = next(iter(value['openapi'].values()))
    generated_schema = spec['paths']['/directory']['get']['responses']['200']['content']['application/json']['schema']
    assert 'title' not in inventory_schema['items']
    assert generated_schema['items']['title'] == 'Customer'
    assert all(address_labels(f) == {'address'} for f in fields)
    assert all('POSTAL_ADDRESS_CONTEXT' in f['matches'][0]['reasons'] for f in fields)
    expected = [{'items': True}] + ([] if direct else [{'property': 'address'}, {'items': True}])
    assert all(f['target']['path'] == [*expected, {'property': f['target']['path'][-1]['property']}]
               for f in fields)
    assert all(any(s['artifact'].startswith('OpenAPI/') for s in f['sources']) for f in fields)


@pytest.mark.parametrize('owner,member,direct', [
    ('Product', 'address', False), ('AddressRecord', 'address', True),
    ('Location', 'address', True), ('UserPreferences', 'address', False),
    ('Customer', 'warehouse', False),
])
def test_generic_or_business_models_do_not_inherit_customer_postal_context(owner, member, direct):
    fields = report_fields(bundle(owner, member, direct=direct))
    assert len(fields) == 4
    # Existing address.street name matching is separate from the new person context.
    assert all('POSTAL_ADDRESS_CONTEXT' not in m['reasons'] for f in fields for m in f['matches'])
    assert all(not address_labels(f) for f in fields if f['target']['path'][-1]['property'] != 'street')
    if owner == 'Product':
        assert all(not address_labels(f) for f in fields)


def test_shared_address_schema_keeps_person_context_at_each_use_site():
    value = bundle(shared=True)
    assert all(address_labels(f) == {'address'} for f in report_fields(value))
    assert all(not address_labels(f) for f in report_fields(value, '/catalog'))


def test_person_owner_does_not_promote_unknown_types_or_raw_request_reads():
    value = bundle(direct=True, mixed=True)
    fields = report_fields(value)
    city = next(f for f in fields if f['target']['path'][-1]['property'] == 'city')
    assert city['state'] == 'unresolved'
    assert any('POSTAL_ADDRESS_CONTEXT' in m['reasons'] for m in city['matches'])
    raw = report_fields(value, '/raw', 'request.body')
    assert len(raw) == 4
    assert all(f['state'] == 'unresolved' and not address_labels(f) for f in raw)


def test_ambiguous_generated_model_owners_are_not_donated_to_inventory():
    value = bundle(direct=True)
    spec = next(iter(value['openapi'].values()))
    body = spec['paths']['/directory']['get']['responses']['200']['content']['application/json']
    # Inventory has one shape; generated alternatives cannot decide its owner.
    postal = {'type': 'object', 'properties': {key: {'type': 'string'} for key in POSTAL}}
    body['schema'] = {'type': 'array', 'items': {
        'anyOf': [dict(postal, title='Customer'), dict(postal, title='Product')]}}
    fields = report_fields(value)
    assert len(fields) == 4
    assert all(not address_labels(f) for f in fields)
    report, _ = analyze(value, {}, '2026-12-11T00:00:00Z')
    assert any(i['code'] == 'AMBIGUOUS_DECLARATION_HINT' for i in report['issues'])


def test_same_status_media_source_variants_do_not_restore_one_model_title():
    artifacts = _scan({'package.json': json.dumps({'name': 'variants',
        'scripts': {'start': 'node app.js'}, 'dependencies': {'express': '4', 'mongoose': '8'}}),
        'app.js': """
const app=require('express')(); const db=require('mongoose');
const Customer=db.model('Customer',new db.Schema({street:String,postalCode:String,city:String,country:String,password:String},
  {toJSON:{transform(doc,ret){delete ret.password;}}}));
const Product=db.model('Product',new db.Schema({street:String,postalCode:String,city:String,country:String,password:String},
  {toJSON:{transform(doc,ret){delete ret.password;}}}));
app.get('/directory',async(req,res)=>{
  if(req.query.kind) return res.json(await Customer.find({}));
  return res.json(await Product.find({}));
});
app.listen(3000);
"""})
    value = {'inventory': artifacts['code_inventory.json'], 'flow': artifacts['code_flow.json'],
             'openapi': {k[8:-5]: v for k, v in artifacts.items() if k.startswith('OpenAPI/')}}
    fields = report_fields(value)
    assert fields and all(not address_labels(f) for f in fields)
    schema = next(iter(value['openapi'].values()))['paths']['/directory']['get']['responses']['200']['content']['application/json']['schema']
    assert 'title' not in schema.get('items', {})

