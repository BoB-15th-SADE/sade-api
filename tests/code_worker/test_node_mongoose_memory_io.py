"""Mongoose document mutations become database writes only when persisted."""

import json

from sade_code_worker.analysis.sensitive.validation import validate_bundle

from .test_node_scan import _scan
from .test_node_privacy import _express, _taint


def scan(body, *, helpers='', dependencies=None):
    artifacts = _scan({
        'package.json': json.dumps({'name': 'records', 'scripts': {'start': 'node app.js'},
            'dependencies': {'express': '4', 'mongoose': '8', **(dependencies or {})}}),
        'app.js': """
const app = require('express')();
const mongoose = require('mongoose');
mongoose.connect('mongodb://database/records');
const Record = mongoose.model('Record', new mongoose.Schema({tags:[String], email:String}));
""" + helpers + "\napp.post('/records', async (req, res) => {\n" + body + """
  res.json({ok:true});
});
app.listen(3000);
""",
    })
    validate_bundle({'inventory': artifacts['code_inventory.json'], 'flow': artifacts['code_flow.json'],
        'openapi': {name[8:-5]: value for name, value in artifacts.items() if name.startswith('OpenAPI/')}})
    return [edge for edge in artifacts['code_flow.json']['edges']
            if edge['kind'] == 'database_access' and edge.get('entry_api')]


def calls(edges):
    return [(edge['database']['repository_call']['method_name'], edge['database']['operation'])
            for edge in edges]


def test_document_array_mutations_preserve_only_the_read_save_and_atomic_update():
    edges = scan("""
  const record = await Record.findById(req.body.id);
  record.tags.push(req.body.email);
  const tags = record.tags;
  const position = tags.indexOf(req.body.email);
  tags.splice(position, 1);
  addTag(tags, req.body.email);
  await record.save();
  await Record.updateOne({_id:req.body.id}, {$push:{tags:req.body.email}});
""", helpers='function addTag(tags, value) { tags.push(value); }')
    assert sorted(calls(edges)) == [('findById', 'read'), ('save', 'write'), ('updateOne', 'write')]
    assert all(edge['database']['tables'] == [{'name': 'Record'}] for edge in edges)


def test_unsaved_new_document_changes_do_not_issue_database_io():
    assert scan("""
  const record = new Record({tags:[]});
  record.tags.push(req.body.email);
  record.tags.pull(req.body.email);
  record.tags.unshift('first');
  record.tags.shift();
  record.tags.pop();
  record.tags.addToSet('unique');
  record.tags.nonAtomicPush('last');
  record.tags.indexOf('last');
  record.tags.lastIndexOf('last');
  record.tags.includes('last');
  record.set('email', req.body.email);
  record.markModified('tags');
  record.unmarkModified('email');
""") == []


def test_memory_method_names_do_not_hide_source_calls_or_other_drivers():
    edges = scan("""
  const record = new Record({tags:[]});
  record.tags.push(req.body.email);
  await record.save();
  await writer.push(req.body.email);
  await redis.set('email', req.body.email);
  await collection.updateOne({_id:req.body.id}, {$push:{tags:req.body.email}});
""", helpers="""
const redis = require('redis').createClient({url:'redis://cache:6379'});
const {MongoClient} = require('mongodb');
const collection = new MongoClient('mongodb://database/records').db('records').collection('events');
const writer = {push(value) { return Record.updateOne({}, {$push:{tags:value}}); }};
""", dependencies={'redis':'4', 'mongodb':'6'})
    assert sorted(calls(edges)) == [('save', 'write'), ('set', 'write'),
                                   ('updateOne', 'write'), ('updateOne', 'write')]


def test_memory_mutations_are_not_privacy_database_sinks_but_atomic_updates_are():
    taints, _ = _taint(_express("""
const mongoose = require('mongoose');
mongoose.connect('mongodb://database/records');
const Record = mongoose.model('Record', new mongoose.Schema({tags:[String]}));
app.post('/records', async (req: {body:{email:string}}, res) => {
  const record = await Record.findOne({});
  record.tags.push(req.body.email);
  await Record.updateOne({}, {$push:{tags:req.body.email}});
  res.end();
});
""", {'mongoose':'8'}))
    findings = [finding for finding in taints[('POST', '/records')]['findings']
                if finding['sink']['kind'] == 'database']
    assert len(findings) == 1
    assert findings[0]['source']['field'] == 'email'
    assert findings[0]['sink']['operation'] == 'write'
    assert findings[0]['sink']['table'] == 'Record'


def test_model_and_document_custom_methods_keep_their_existing_write_evidence():
    for declaration, invocation in (
        ("Record.push=function(value){return Record.updateOne({},{$set:{email:value}});};",
         "await Record.push(req.body.email);"),
        ("const schema=new mongoose.Schema({email:String});"
         "schema.statics.push=function(value){return this.updateOne({},{$set:{email:value}});};"
         "const Custom=mongoose.model('Custom',schema);", "await Custom.push(req.body.email);"),
        ("const schema=new mongoose.Schema({email:String});"
         "schema.methods.push=function(value){return this.updateOne({},{$set:{email:value}});};"
         "const Custom=mongoose.model('Custom',schema);",
         "const record=new Custom();await record.push(req.body.email);"),
    ):
        assert calls(scan(invocation, helpers=declaration)) == [('push', 'write')]
