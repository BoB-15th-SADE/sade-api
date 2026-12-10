"""Request-origin document values follow the source serializer, never field evidence guesses."""

import json

from .test_node_privacy import _express
from .test_node_scan import _scan


def scan(body, *, to_json="delete ret.password;", to_object=None, fields="email:String,password:String,phone:String",
         setup=""):
    options = "toJSON:{transform(doc,ret){" + to_json + "}}"
    if to_object is not None:
        options += ",toObject:{transform(doc,ret){" + to_object + "}}"
    files = _express("""
import mongoose from 'mongoose';
mongoose.connect('mongodb://database/records');
const schema = new mongoose.Schema({""" + fields + "},{" + options + "});\n" + setup + """
const Record = mongoose.model('Record',schema);
app.post('/record',async(req,res)=>{
  let doc = new Record({email:req.body.email,password:req.body.password,phone:req.body.phone});
""" + body + "\n});\n", {'mongoose': '8'})
    artifacts = _scan(files)
    api, = artifacts['code_inventory.json']['apis']
    return api['code']['privacy_taint'], artifacts


def sources(taint, kind='response'):
    return sorted(f['source']['field'] for f in taint['findings'] if f['sink']['kind'] == kind)


def test_json_delete_literal_and_copy_use_exact_paths_on_the_same_schema_line():
    taint, _ = scan('res.json(doc);', to_json="ret.alias=ret.phone; delete ret.phone; delete ret.password; ret.email='masked';")
    assert sources(taint) == ['phone']


def test_direct_scalar_reads_remain_raw_even_when_json_removes_them():
    taint, _ = scan('res.json({secret:doc.password,plain:doc.email});', to_json="delete ret.password; ret.email='masked';")
    assert sources(taint) == ['email', 'password']


def test_real_documents_in_wrappers_and_arrays_are_json_transformed():
    taint, _ = scan('function wrap(value){return {rows:[value]};} res.json(wrap(doc));')
    assert sources(taint) == ['email', 'phone']


def test_json_stringify_applies_the_document_transform_once():
    taint, _ = scan('res.send(JSON.stringify({rows:[doc]}));')
    assert sources(taint) == ['email', 'phone']


def test_explicit_to_object_uses_its_own_transform_and_returns_a_plain_value():
    for body in ('const plain=doc.toObject(); res.json({rows:[plain]});',
                 'const box={doc};const plain=box.doc.toObject();res.json(plain);',
                 'const box={rows:[doc]};const plain=box.rows[0].toObject();res.json(plain);'):
        taint, _ = scan(body, to_object="delete ret.email;")
        assert sources(taint) == ['password', 'phone']
    taint, _ = scan('const rows=[doc];res.json(rows.toObject());')
    assert not sources(taint) and taint['status'] == 'partial'
    taint, _ = scan('doc=doc.toObject();res.json(doc);', to_object='delete ret.password;')
    assert sources(taint) == ['email', 'phone'] and taint['status'] == 'complete'
    for body in ('doc=doc.toObject();doc.password=req.body.password;res.json(doc);',
                 'doc=doc.toObject();const plain=doc;plain.password=req.body.password;res.json(plain);'):
        taint, _ = scan(body, to_object='delete ret.password;')
        assert sources(taint) == ['email', 'password', 'phone'] and taint['status'] == 'complete'
    taint, _ = scan('doc=doc.toObject();doc.password=req.body.password;res.send(JSON.stringify(doc));',
                   to_object='delete ret.email;delete ret.password;delete ret.phone;')
    assert sources(taint) == ['password'] and taint['status'] == 'complete'


def test_explicit_to_json_returns_a_plain_value_with_copied_source_identity():
    taint, _ = scan('const plain=doc.toJSON(); plain.password=req.body.password; res.json({alias:plain.alias,secret:plain.password});',
                   to_json="ret.alias=ret.email; delete ret.email; delete ret.password; delete ret.phone;")
    assert sources(taint) == ['email', 'password']


def test_save_retains_request_origin_and_raw_storage_paths_before_json_masking():
    taint, _ = scan('async function persist(value){return await value.save();} const saved=await persist(doc); res.json(saved);')
    assert sources(taint) == ['email', 'phone']
    assert sources(taint, 'database') == ['email', 'password', 'phone']
    assert sorted(f['sink']['column'] for f in taint['findings'] if f['sink']['kind'] == 'database') == ['email', 'password', 'phone']


def test_unsupported_transforms_and_instance_changes_do_not_claim_raw_document_json():
    taint, _ = scan('res.json(doc);', to_json="if(ret.email) delete ret.password;")
    assert not sources(taint) and taint['status'] == 'partial'
    for body in ("doc.toJSON=()=>({password:doc.password}); res.json(doc);",
                 "require('opaque').mutate(doc); res.send(JSON.stringify({doc}));",
                 "const box={doc};const alias=box.doc;alias.toJSON=()=>({password:doc.password});res.json(doc);",
                 "const box={doc};require('opaque').mutate(box);res.json(doc);",
                 "function change(value=(doc.toJSON=()=>({password:doc.password}))){} change();res.json(doc);",
                 "const box={doc,toJSON(){return {password:doc.password}}};res.json(box);"):
        taint, _ = scan(body)
        assert not sources(taint) and taint['status'] == 'partial'

    for setup, change in (("const alias=doc;", "alias.email=req.body.password;"),
                          ("const alias=doc;", "alias.email='masked';"),
                          ("const box={doc};const alias=box.doc;", "alias.email=req.body.password;"),
                          ("const box={doc};const alias=box.doc;", "alias.email='masked';"),
                          ("const box={doc};", "box.doc.email=req.body.password;"),
                          ("const box={doc};", "box.doc.email='masked';")):
        taint, _ = scan(setup + change + 'res.json(doc);')
        assert not sources(taint) and taint['status'] == 'partial'
    taint, _ = scan('doc.email=req.body.password;res.json(doc);')
    assert sources(taint) == ['password', 'phone']
    taint, _ = scan("doc.email='masked';res.json(doc);")
    assert sources(taint) == ['phone']


def test_spread_does_not_keep_a_document_json_deletion_mask():
    taint, _ = scan('const spread={...doc}; res.json(spread);')
    assert 'password' in sources(taint) and taint['status'] == 'partial'
    assert all(f.get('uncertain') for f in taint['findings'] if f['sink']['kind'] == 'response')


def test_private_field_tags_never_change_shared_schemas_or_public_artifacts():
    taint, artifacts = scan('res.json(doc);')
    assert sources(taint) == ['email', 'phone']
    encoded = json.dumps(artifacts)
    assert 'x-sade-mongoose-taint-origin' not in encoded and 'document_tag' not in encoded
    schemas = artifacts['code_inventory.json']['$defs']
    assert any('password' in schema.get('properties', {}) for schema in schemas.values())


def test_known_native_date_default_does_not_hide_unrelated_request_fields():
    taint, _ = scan('res.json(doc);', fields='email:String,password:String,phone:String,orders:[{date:{type:Date,default:Date.now()}}]')
    assert sources(taint) == ['email', 'phone']
    taint, _ = scan('res.json(doc);', fields='email:String,password:String,phone:String,date:{type:Date,default:()=>new Date()}')
    assert not sources(taint) and taint['status'] == 'partial'
