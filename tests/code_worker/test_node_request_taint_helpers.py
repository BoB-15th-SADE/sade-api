"""Request helpers sharing a source line with a database or HTTP call."""

from .test_node_privacy import _express, _sinks, _taint


MODEL = """
import mongoose from 'mongoose';
import axios from 'axios';
mongoose.connect('mongodb://database/records');
const Customer = mongoose.model('Customer', new mongoose.Schema({email:String}));
function payload(req) { console.log(req.body.email); return {email:req.body.email}; }
"""


def scan(routes):
    taints, _ = _taint(_express(MODEL + routes, {'mongoose': '8', 'axios': '1'}))
    return {path: value for (_, path), value in taints.items()}


def test_nested_request_helper_reaches_the_actual_database_call():
    taints = scan("""
app.post('/nested', (req,res) => {
  Customer.create(payload(req));
  res.end();
});
app.post('/separate', (req,res) => {
  const data = payload(req);
  Customer.create(data);
  res.end();
});
""")
    for path in ('/nested', '/separate'):
        assert _sinks(taints[path]) == [('email', 'database'), ('email', 'log')]
        sink = next(f['sink'] for f in taints[path]['findings'] if f['sink']['kind'] == 'database')
        assert sink['operation'] == 'write' and sink['table'] == 'Customer'
        assert sink['database'] == 'records' and sink['system'] == 'mongodb'


def test_unrelated_calls_on_the_sink_line_keep_their_own_effects():
    taint = scan("""
function identity(value) { return value; }
app.post('/separate-effects', (req,res) => {
  const email = req.body.email;
  console.log(identity(email)); Customer.create({public:true});
  res.end();
});
""")['/separate-effects']
    assert _sinks(taint) == [('email', 'log')]


def test_same_line_read_and_http_calls_keep_the_actual_sink_identity():
    taints = scan("""
function send(url,req) { return axios.post(url, {email:req.body.email}); }
app.post('/first', (req,res) => { send('http://audit:80/one',req); res.end(); });
app.post('/second', (req,res) => { send('http://audit:80/two',req); res.end(); });
app.post('/read-write', (req,res) => {
  const email = req.body.email;
  Customer.findOne({email}); Customer.create({email});
  res.end();
});
app.post('/lookup', (req,res) => {
  const email = req.body.email;
  Customer.findOne({email}); axios.post('http://audit:80/events', {email});
  res.end();
});
""")
    taint = taints['/lookup']
    assert _sinks(taint) == [('email', 'database'), ('email', 'http')]
    database = next(f['sink'] for f in taint['findings'] if f['sink']['kind'] == 'database')
    http = next(f['sink'] for f in taint['findings'] if f['sink']['kind'] == 'http')
    assert database['operation'] == 'read' and database['table'] == 'Customer'
    assert database['database'] == 'records' and database['system'] == 'mongodb'
    assert http['method'] == 'POST' and http['path'] == '/events' and http['target'] == 'audit'
    assert taints['/first']['findings'][0]['sink']['path'] == '/one'
    assert taints['/second']['findings'][0]['sink']['path'] == '/two'
    assert sorted(f['sink']['operation'] for f in taints['/read-write']['findings']) == ['read', 'write']


def test_dead_helpers_and_opaque_callbacks_are_not_promoted_to_database_flows():
    taints = scan("""
app.post('/dead', (req,res) => {
  return res.end();
  Customer.create(payload(req));
});
app.post('/opaque', (req,res) => {
  require('opaque').run(() => payload(req)); Customer.create({public:true});
  res.end();
});
""")
    assert not any(f['sink']['kind'] == 'database' for t in taints.values() for f in t['findings'])
    assert taints['/opaque']['status'] == 'partial'
    assert 'call_target_unresolved' in taints['/opaque']['unresolved']


def test_ambiguous_same_line_targets_are_not_borrowed_from_another_call():
    taint = scan("""
app.post('/two-targets', (req,res) => {
  const email = req.body.email;
  axios.post('http://first:80/events', {email}); axios.post('http://second:80/events', {email});
  res.end();
});
""")['/two-targets']
    assert taint['findings']
    for finding in taint['findings']:
        assert finding['sink']['kind'] == 'http' and finding['sink']['path'] == '/events'
        assert 'target' not in finding['sink']


def test_unknown_helper_destination_does_not_inherit_another_apis_known_url():
    taints = scan("""
function send(url,req) { return axios.post(url, {email:req.body.email}); }
app.post('/known', (req,res) => { send('http://audit:80/known',req); res.end(); });
app.post('/unknown', (req,res) => { send(req.body.url,req); res.end(); });
""")
    known = taints['/known']['findings'][0]['sink']
    unknown = taints['/unknown']['findings'][0]['sink']
    assert known['kind'] == 'http' and known['method'] == 'POST' and known['path'] == '/known'
    assert unknown['kind'] == 'http' and unknown['method'] == 'POST'
    assert 'path' not in unknown and 'target' not in unknown


def test_tableless_redis_metadata_stays_on_compatible_unambiguous_sinks():
    taints, _ = _taint(_express(MODEL + """
import Redis from 'ioredis';
const cache=new Redis(process.env.REDIS_URL);
const first=new Redis('redis://first-cache:6379/1');
const second=new Redis('redis://second-cache:6379/2');
function identity(value){console.log(value);return value;}
app.post('/mixed',(req,res)=>{
  const email=req.body.email;
  identity(email);cache.set('key',email);Customer.create({email});
  res.end();
});
app.post('/ambiguous',(req,res)=>{
  const email=req.body.email;
  first.set('key',email);second.set('key',email);
  res.end();
});
""", {'mongoose': '8', 'axios': '1', 'ioredis': '5'}))
    findings = taints[('POST', '/mixed')]['findings']
    redis, = [f['sink'] for f in findings if f['sink'].get('repository') == 'redis']
    model, = [f['sink'] for f in findings if f['sink'].get('table') == 'Customer']
    logged, = [f['sink'] for f in findings if f['sink']['kind'] == 'log']
    assert redis['system'] == 'redis' and 'database' not in redis and 'table' not in redis
    assert (model['system'], model['database']) == ('mongodb', 'records')
    assert 'system' not in logged and 'database' not in logged
    ambiguous = taints[('POST', '/ambiguous')]['findings']
    assert len(ambiguous) == 2
    assert all(f['sink']['repository'] == 'redis' and 'database' not in f['sink'] for f in ambiguous)
