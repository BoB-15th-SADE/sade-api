"""Only request values actually placed in supported Mongoose documents reach save."""

from .test_node_privacy import _express, _taint


def scan(routes, schema='{contact:String, tags:[String]}', setup=''):
    taints, flow = _taint(_express("""
import mongoose from 'mongoose';
mongoose.connect('mongodb://database/records');
const schema = new mongoose.Schema(""" + schema + ");\n" + setup + """
const Record = mongoose.model('Record', schema);
""" + routes, {'mongoose': '8'}))
    return {path: value for (_, path), value in taints.items()}, flow


def writes(taint):
    return [f for f in taint['findings'] if f['sink']['kind'] == 'database' and f['sink']['operation'] == 'write']


def test_constructed_documents_reach_save_with_the_actual_destination_field():
    taints, _ = scan("""
app.post('/local', async(req,res) => {
  const doc = new Record({contact:req.body.email});
  await doc.save();
  res.end();
});
app.post('/inline', async(req,res) => {
  await new Record({contact:req.body.email}).save();
  res.end();
});
""")
    for taint in taints.values():
        finding, = writes(taint)
        assert finding['source']['field'] == 'email'
        assert finding['sink']['table'] == 'Record' and finding['sink']['column'] == 'contact'
    local, = writes(taints['/local'])
    assert local['sink']['line'] == local['source']['line'] + 1


def test_awaited_document_assignment_and_source_helper_save_keep_model_proof():
    taints, _ = scan("""
async function persist(doc) { return await doc.save(); }
function fill(doc,email) { doc.contact = email; }
app.post('/assigned', async(req,res) => {
  const doc = await Record.findById('fixed-id');
  fill(doc, req.body.email);
  await persist(doc);
  res.end();
});
""")
    finding, = writes(taints['/assigned'])
    assert finding['source']['field'] == 'email' and finding['sink']['column'] == 'contact'
    assert finding['sink']['function'] == 'persist'


def test_nested_array_additions_reach_save_but_splice_positions_do_not():
    taints, flow = scan("""
app.post('/push', async(req,res) => {
  const doc = await Record.findById('fixed-id');
  doc.tags.push(req.body.email);
  await doc.save();
  res.end();
});
app.post('/splice', async(req,res) => {
  const doc = await Record.findById('fixed-id');
  doc.tags.splice(0, req.body.phone, req.body.email);
  await doc.save();
  res.end();
});
app.post('/removed', async(req,res) => {
  const doc = await Record.findById('fixed-id');
  const removed = doc.tags.splice(0, 0, req.body.email);
  console.log(removed);
  res.end();
});
app.post('/cleared', async(req,res) => {
  const doc = await Record.findById('fixed-id');
  doc.tags.push(req.body.email);
  doc.tags.splice(0);
  await doc.save();
  res.end();
});
""")
    for taint in (taints['/push'], taints['/splice']):
        finding, = writes(taint)
        assert finding['source']['field'] == 'email' and finding['sink']['column'] == 'tags'
    assert not taints['/removed']['findings']
    assert not writes(taints['/cleared']) and taints['/cleared']['status'] == 'partial'
    assert all(edge['database']['repository_call']['method_name'] not in ('push', 'splice')
               for edge in flow['edges'] if edge['kind'] == 'database_access')


def test_unsaved_changes_and_a_local_class_named_record_do_not_become_db_writes():
    taints, _ = scan("""
app.post('/unsaved', (req,res) => {
  const doc = new Record({contact:req.body.email});
  doc.tags.push(req.body.phone);
  res.end();
});
app.post('/fake', async(req,res) => {
  class Record { constructor(data) { this.contact = data.contact; } save() { return this.contact; } }
  const doc = new Record({contact:req.body.email});
  await doc.save();
  res.end();
});
""")
    assert all(not writes(taint) for taint in taints.values())


def test_read_predicate_does_not_taint_the_returned_document():
    taints, _ = scan("""
app.post('/lookup', async(req,res) => {
  const doc = await Record.findOne({contact:req.body.email});
  await doc.save();
  res.end();
});
""")
    assert not writes(taints['/lookup'])
    assert any(f['sink']['operation'] == 'read' for f in taints['/lookup']['findings'])


def test_unawaited_and_lean_query_aliases_are_not_document_saves():
    taints, _ = scan("""
async function make(req) { return new Record({contact:req.body.email}); }
function* generate(req) { return new Record({contact:req.body.email}); }
async function persist(doc) { return await doc.save(); }
app.post('/awaited-helper', async(req,res) => {
  const doc = await make(req);
  await doc.save();
  res.end();
});
app.post('/unawaited-helper', async(req,res) => {
  const doc = make(req);
  await doc.save();
  res.end();
});
app.post('/unawaited-forwarded', async(req,res) => {
  const doc = make(req);
  await persist(doc);
  res.end();
});
app.post('/generator', async(req,res) => {
  const doc = await generate(req);
  await doc.save();
  res.end();
});
app.post('/query', async(req,res) => {
  const doc = Record.findById('fixed-id');
  const alias = doc;
  alias.contact = req.body.email;
  await alias.save();
  res.end();
});
app.post('/lean', async(req,res) => {
  const doc = await Record.findById('fixed-id').lean();
  const alias = doc;
  alias.contact = req.body.email;
  await alias.save();
  res.end();
});
""")
    assert len(writes(taints['/awaited-helper'])) == 1
    assert all(not writes(taint) for path, taint in taints.items() if path != '/awaited-helper')


def test_custom_setters_hooks_plugins_and_casts_keep_plaintext_storage_unresolved():
    routes = """
app.post('/unsafe', async(req,res) => {
  const doc = new Record({contact:req.body.email});
  await doc.save();
  res.end();
});
"""
    for schema, setup in (
        ('{contact:{type:String,set:value => "masked"}}', ''),
        ('{contact:{type:String,cast:value => "masked"}}', ''),
        ('{contact:String}', "schema.pre('save', function() { this.contact = 'masked'; });"),
        ('{contact:String}', "schema.plugin(require('opaque-plugin'));"),
        ("{contact:require('opaque-type').Type}", ''),
        ('{contact:UnknownType}', ''),
        ("{contact:'unsupported-type'}", ''),
    ):
        taints, _ = scan(routes, schema, setup)
        assert not writes(taints['/unsafe'])
        assert taints['/unsafe']['status'] == 'partial'


def test_opaque_document_mutation_does_not_claim_unchanged_plaintext_storage():
    taints, _ = scan("""
app.post('/opaque', async(req,res) => {
  const doc = new Record({contact:req.body.email});
  require('opaque').mutate(doc);
  await doc.save();
  res.end();
});
app.post('/override', (req,res) => {
  const doc = new Record({contact:req.body.email});
  doc.toJSON = () => ({contact:'masked'});
  res.json({doc});
});
app.post('/scalar', (req,res) => {
  const doc = new Record({contact:req.body.email});
  doc.toJSON = () => ({contact:'masked'});
  res.json(doc.contact);
});
app.post('/escape', (req,res) => {
  const doc = new Record({contact:req.body.email});
  require('opaque').mutate(doc);
  res.json(doc);
});
""")
    assert not writes(taints['/opaque'])
    assert taints['/opaque']['status'] == 'partial'
    for path in ('/override', '/escape'):
        assert not taints[path]['findings'] and taints[path]['status'] == 'partial'
    assert any(f['sink']['kind'] == 'response' for f in taints['/scalar']['findings'])


def test_storage_uses_declared_paths_and_rejects_unsupported_structural_casts():
    routes = """
app.post('/extra-created', async(req,res) => {
  const doc = new Record({contact:'fixed',extra:req.body.email});
  await doc.save();
  res.json(doc.extra);
});
app.post('/extra-assigned', async(req,res) => {
  const doc = new Record({contact:'fixed'});
  doc.extra = req.body.email;
  await doc.save();
  res.json(doc.extra);
});
app.post('/scalar-object', async(req,res) => {
  const doc = new Record({contact:{email:req.body.email}});
  await doc.save();
  res.end();
});
app.post('/scalar-array', async(req,res) => {
  const doc = new Record({contact:[req.body.email]});
  await doc.save();
  res.end();
});
app.post('/assigned-scalar-array', async(req,res) => {
  const doc = new Record({contact:'fixed'});
  doc.contact = [req.body.email];
  await doc.save();
  res.end();
});
app.post('/valid', async(req,res) => {
  const doc = new Record({contact:req.body.email,tags:[req.body.phone]});
  await doc.save();
  res.end();
});
"""
    for schema in ('{contact:String,tags:[String]}', '{contact:String,tags:[String]}, {strict:true}'):
        taints, _ = scan(routes, schema)
        assert not taints['/extra-created']['findings']
        assert not writes(taints['/extra-assigned'])
        assert any(f['sink']['kind'] == 'response' for f in taints['/extra-assigned']['findings'])
        for path in ('/scalar-object', '/scalar-array', '/assigned-scalar-array'):
            assert not writes(taints[path]) and taints[path]['status'] == 'partial'
        assert sorted(f['sink']['column'] for f in writes(taints['/valid'])) == ['contact', 'tags']
    for options in ('{strict:false}', '{strict:process.env.STRICT}'):
        taints, _ = scan(routes, '{contact:String,tags:[String]}, ' + options)
        assert not writes(taints['/valid']) and taints['/valid']['status'] == 'partial'
