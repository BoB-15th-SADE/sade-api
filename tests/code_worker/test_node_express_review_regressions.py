"""PR #221: a credential read alone cannot establish an unauthenticated path."""

import json

import pytest

from .test_node_express_auth import rows, scan


@pytest.mark.parametrize('source,path,expected', [
    ("app.all('*',gate); app.get('/items',done);", '/items', 'required'),
    ("app.param('id',gate); app.get('/items/:id',done);", '/items/{id}', 'required'),
    ("app.route('/items').all(gate).get(done);", '/items', 'required'),
    ("app.get('/items',gate,done);", '/items', 'required'),
])
def test_registered_guards_agree_in_inventory_and_openapi(source, path, expected):
    artifact = scan("""
function gate(req,res,next) { if (!req.headers.authorization) return res.status(401).end(); next(); }
function done(req,res) { res.json({ok:true}); }
""" + source)
    code = rows(artifact)[path]['code']
    assert code['auth_evidence']['mode'] == expected
    operation = artifact['OpenAPI/api.json']['paths'][path]['get']
    assert operation.get('security') != []
    assert operation['x-sade-authentication'] == expected


@pytest.mark.parametrize('setup,body', [
    ("const createError=require('http-errors');", "if (!req.headers.authorization) throw createError(401); next();"),
    ('', "if (!req.user) throw new Error('unauthorized'); next();"),
    ('function currentUser(req,res){if(!req.session.user) res.status(401).end(); return req.session.user;}',
     'currentUser(req,res); next();'),
    ("const basicAuth=require('basic-auth');", "const user=basicAuth(req); if (!user || user.name!=='a' || user.pass!=='b') res.status(401).end(); else next();"),
])
def test_unproven_denials_do_not_claim_optional_authentication(setup, body):
    artifact = scan(setup + '\nfunction gate(req,res,next){' + body + "}\napp.get('/items',gate,(req,res)=>res.json({ok:true}));")
    evidence = rows(artifact)['/items']['code']['auth_evidence']
    assert evidence['mode'] in {'required', 'unknown'}
    assert 'credential_branch_skipped' not in evidence['conditions']
    assert artifact['OpenAPI/api.json']['paths']['/items']['get'].get('security') != []


def test_throwing_handler_does_not_claim_optional_authentication():
    artifact = scan("""
const createError=require('http-errors');
app.get('/items',(req,res)=>{ if(!req.headers.authorization) throw createError(401); res.json({ok:true}); });
""")
    assert rows(artifact)['/items']['code']['auth_evidence']['mode'] in {'required', 'unknown'}


@pytest.mark.parametrize('body', [
    "const token=req.headers.authorization; next();",
    "if(req.headers.authorization) { req.user='present'; } next();",
])
def test_optional_requires_a_visible_credential_free_continuation(body):
    artifact = scan('function gate(req,res,next){' + body + "}\napp.get('/items',gate,(req,res)=>res.json({ok:true}));")
    evidence = rows(artifact)['/items']['code']['auth_evidence']
    assert evidence['mode'] == 'optional'
    assert 'credential_branch_skipped' in evidence['conditions']


def test_federated_login_openapi_uses_the_final_authentication_evidence():
    artifact = scan("""
const passport=require('passport');
const {Strategy:Google}=require('passport-google-oauth20');
passport.use('signin',new Google({},()=>{}));
app.get('/items',passport.authenticate('signin'),(req,res)=>res.redirect('/'));
""", {'package.json': json.dumps({'name':'api','scripts':{'start':'node app.js'},
                                  'dependencies':{'express':'4','passport':'0.7','passport-google-oauth20':'2'}})})
    assert rows(artifact)['/items']['code']['auth_evidence']['mode'] == 'anonymous'
    assert artifact['OpenAPI/api.json']['paths']['/items']['get']['security'] == []


@pytest.mark.parametrize('registration', [
    "app.all('/elsewhere',gate);",
    "app.post('/items',gate);",
    "app.param('other',gate);",
])
def test_unrelated_guards_do_not_protect_a_public_route(registration):
    artifact = scan("function gate(req,res,next){if(!req.headers.authorization)return res.sendStatus(401);next();}"
                    + registration + "app.get('/items',(req,res)=>res.json({ok:true}));")
    api = next(api for api in artifact['code_inventory.json']['apis'] if api['method'] == 'GET')
    assert api['code']['auth_evidence']['mode'] == 'anonymous'


def test_a_later_all_registration_does_not_protect_an_earlier_route():
    artifact = scan("app.get('/items',(req,res)=>res.json({ok:true}));"
                    "app.all('*',(req,res,next)=>{if(!req.headers.authorization)return res.sendStatus(401);next();});")
    assert rows(artifact)['/items']['code']['auth_evidence']['mode'] == 'anonymous'


@pytest.mark.parametrize('setup', [
    "function gate(req,res,next){if(!req.session.userId)return res.sendStatus(401);next();}",
    "function gate(req,res,next){if(req.isAuthenticated())return next();res.redirect('/login');}",
    "const jwt=require('jsonwebtoken');function gate(req,res,next){const token=req.headers.authorization; jwt.verify(token,'fixture',(err,user)=>{if(err)return res.sendStatus(401);req.user=user;next();});}",
    "const {requiresAuth}=require('express-openid-connect'); const gate=requiresAuth();",
    "const {expressjwt}=require('express-jwt'); const gate=expressjwt({}).unless({path:['/public']});",
])
def test_supported_main_authentication_patterns_remain_required(setup):
    artifact = scan(setup + "app.get('/items',gate,(req,res)=>res.json({ok:true}));")
    code = rows(artifact)['/items']['code']
    assert code['auth_evidence']['mode'] == 'required'
    assert code['access']
    operation = artifact['OpenAPI/api.json']['paths']['/items']['get']
    assert operation.get('security') != []
    assert operation.get('x-sade-authentication') == 'required' or operation.get('security')


def test_parent_all_guard_is_inherited_by_a_mounted_router():
    artifact = scan("""
function gate(req,res,next){if(!req.headers.authorization)return res.sendStatus(401);next();}
const router=express.Router(); router.get('/items',(req,res)=>res.json({ok:true}));
app.all('*',gate);app.use('/api',router);
""")
    assert rows(artifact)['/api/items']['code']['auth_evidence']['mode'] == 'required'


def test_a_param_callback_does_not_apply_when_its_optional_segment_is_absent():
    artifact = scan("""
function gate(req,res,next,id){if(!req.headers.authorization)return res.sendStatus(401);next();}
app.param('id',gate);app.get('/items/:id?',(req,res)=>res.json({ok:true}));
""")
    apis = rows(artifact)
    assert apis['/items']['code']['auth_evidence']['mode'] == 'anonymous'
    assert apis['/items/{id}']['code']['auth_evidence']['mode'] == 'required'


@pytest.mark.parametrize('literal', ['x','y'])
def test_a_literal_predecessor_cannot_protect_every_parameter_value(literal):
    artifact = scan("function gate(req,res,next){if(!req.headers.authorization)return res.sendStatus(401);next();}"
                    + "app.get('/items/" + literal + "',gate,(req,res)=>res.end());"
                    + "app.get('/items/:id',(req,res)=>res.end());")
    assert rows(artifact)['/items/{id}']['code']['auth_evidence']['mode'] == 'unknown'


def test_replacing_the_session_predicate_cannot_establish_authentication():
    artifact = scan("""
app.use((req,res,next)=>{req.isAuthenticated=()=>true;next();});
function gate(req,res,next){if(req.isAuthenticated())return next();res.redirect('/login');}
app.get('/items',gate,(req,res)=>res.json({ok:true}));
""")
    assert rows(artifact)['/items']['code']['auth_evidence']['mode'] == 'unknown'


def test_removed_federated_strategy_is_not_an_anonymous_login_path():
    artifact = scan("""
const passport=require('passport'); const {Strategy:Google}=require('passport-google-oauth20');
passport.use('signin',new Google({},()=>{}));passport.unuse('signin');
app.get('/items',passport.authenticate('signin'),(req,res)=>res.redirect('/'));
""", {'package.json': json.dumps({'name':'api','scripts':{'start':'node app.js'},
                                  'dependencies':{'express':'4','passport':'0.7','passport-google-oauth20':'2'}})})
    assert rows(artifact)['/items']['code']['auth_evidence']['mode'] == 'unknown'


def test_missing_credentials_forwarded_as_an_error_require_authentication():
    artifact = scan("""
function gate(req,res,next){if(!req.headers.authorization)return next(new Error('401'));next();}
app.get('/items',gate,(req,res)=>res.json({ok:true}));
""")
    assert rows(artifact)['/items']['code']['auth_evidence']['mode'] == 'required'


def test_an_error_handler_that_resumes_dispatch_keeps_authentication_unknown():
    artifact = scan("""
function gate(req,res,next){if(!req.headers.authorization)return next(new Error('401'));next();}
app.get('/items',gate,(req,res)=>res.json({ok:true}));
app.use((err,req,res,next)=>next());
""")
    assert rows(artifact)['/items']['code']['auth_evidence']['mode'] == 'unknown'


def test_param_callbacks_follow_path_order_before_authentication_is_concluded():
    artifact = scan("""
function gate(req,res,next,value){if(!req.headers.authorization)return res.sendStatus(401);next();}
app.param('second',gate);
app.param('first',(req,res,next,value)=>{req.headers.authorization='injected';next();});
app.get('/:first/:second',(req,res)=>res.end());
""")
    assert rows(artifact)['/{first}/{second}']['code']['auth_evidence']['mode'] == 'unknown'


@pytest.mark.parametrize('mutation', ['req.user={id:1}', 'req.isAuthenticated=()=>true'])
def test_session_state_supplied_by_earlier_source_does_not_prove_authentication(mutation):
    artifact = scan("app.use((req,res,next)=>{"+mutation+";next();});"
                    "function gate(req,res,next){if(req.isAuthenticated())return next();res.redirect('/login');}"
                    "app.get('/items',gate,(req,res)=>res.end());")
    assert rows(artifact)['/items']['code']['auth_evidence']['mode'] == 'unknown'


@pytest.mark.parametrize('failure,expected', [('return res.sendStatus(401)', 'required'), ('return next()', 'optional'),
                                           ('res.sendStatus(401)', 'unknown')])
def test_jwt_callback_must_finish_the_missing_token_path(failure, expected):
    artifact = scan("const jwt=require('jsonwebtoken');function gate(req,res,next){"
                    "const token=req.headers.authorization;jwt.verify(token,'fixture',(err,user)=>{if(err){"
                    + failure + ";}req.user=user;next();});}app.get('/items',gate,(req,res)=>res.end());")
    assert rows(artifact)['/items']['code']['auth_evidence']['mode'] == expected


def test_unless_only_exempts_the_declared_public_path():
    artifact = scan("const {expressjwt}=require('express-jwt');const gate=expressjwt({}).unless({path:['/public']});"
                    "app.get('/public',gate,(req,res)=>res.end());app.get('/private',gate,(req,res)=>res.end());")
    assert {path:row['code']['auth_evidence']['mode'] for path,row in rows(artifact).items()} == {
        '/public':'anonymous','/private':'required'}


def test_parent_all_guard_is_inherited_by_a_router_used_as_a_route_handler():
    artifact = scan("""
function gate(req,res,next){if(!req.headers.authorization)return res.sendStatus(401);next();}
const router=express.Router();router.get('/items',(req,res)=>res.end());
app.all('*',gate);app.get('/items',router);
""")
    assert rows(artifact)['/items']['code']['auth_evidence']['mode'] == 'required'


@pytest.mark.parametrize('registration', [
    "if(enabled)app.get('/items',(req,res)=>res.end());",
    "if(enabled)app.use((req,res,next)=>next());app.get('/items',(req,res)=>res.end());",
    "const router=express.Router();router.get('/items',(req,res)=>res.end());if(enabled)app.use(router);",
    "app.use(prefix,(req,res,next)=>next());app.get('/items',(req,res)=>res.end());",
    "const router=express.Router();router.get('/items',(req,res)=>res.end());if(enabled)app.get('/items',router);",
])
def test_incomplete_registration_never_proves_an_open_route(registration):
    artifact = scan(registration)
    code = rows(artifact)['/items']['code']
    assert code['auth_evidence']['mode'] == 'unknown'
    assert 'express_registration_unresolved' in code['auth_evidence']['conditions']
    operation = artifact['OpenAPI/api.json']['paths']['/items']['get']
    assert 'security' not in operation


@pytest.mark.parametrize('options,expected', [
    ('{}', 'required'),
    ('{credentialsRequired:false}', 'optional'),
    ('{credentialsRequired:enabled}', 'unknown'),
    ('{credentialsRequired:false,getToken:req=>getToken(req)}', 'unknown'),
])
def test_library_credential_free_proof_requires_a_supported_explicit_policy(options, expected):
    artifact = scan("const {expressjwt}=require('express-jwt');app.get('/items',expressjwt("+options+
                    "),(req,res)=>res.end());")
    evidence = rows(artifact)['/items']['code']['auth_evidence']
    assert evidence['mode'] == expected
    assert ('credential_branch_skipped' in evidence['conditions']) == (expected == 'optional')


@pytest.mark.parametrize('prior', ['/category/:type', '/category/*', '/category/:type(.*)'])
def test_a_disjoint_predecessor_guard_does_not_protect_another_route(prior):
    artifact = scan("function gate(req,res,next){if(!req.headers.authorization)return res.sendStatus(401);next();}"
                    "app.get('"+prior+"',gate);app.get('/:id',(req,res)=>res.end());")
    assert rows(artifact)['/{id}']['code']['auth_evidence']['mode'] != 'required'


@pytest.mark.parametrize('configuration', [
    "const options={credentialsRequired:false};options.getToken=req=>getToken(req);",
    "const options={};if(enabled)options.credentialsRequired=false;",
    "const options={credentialsRequired:false};if(enabled)options.getToken=req=>req.cookies.token;",
])
def test_mutated_or_conditional_library_options_do_not_prove_optional_authentication(configuration):
    artifact = scan("const {expressjwt}=require('express-jwt');"+configuration+
                    "app.get('/items',expressjwt(options),(req,res)=>res.end());")
    evidence = rows(artifact)['/items']['code']['auth_evidence']
    assert evidence['mode'] == 'unknown'
    assert 'credential_branch_skipped' not in evidence['conditions']


@pytest.mark.parametrize('guards', [
    "const guards=[(req,res,next)=>next()];guards.push(require('other-middleware')());",
    "const guards=[];guards.push(gate);",
    "const guards=[gate];guards.pop();",
    "const guards=[[...(runtimeGuards)]];",
])
@pytest.mark.parametrize('registration', [
    "app.use(guards);app.get('/items',(req,res)=>res.end());",
    "app.get('/items',guards,(req,res)=>res.end());",
    "const router=express.Router();router.get('/items',(req,res)=>res.end());app.use(guards,router);",
    "const router=express.Router();router.get('/items',(req,res)=>res.end());app.get('/items',guards,router);",
])
def test_incomplete_middleware_arrays_keep_registration_unresolved(guards, registration):
    artifact = scan("function gate(req,res,next){if(!req.headers.authorization)return res.sendStatus(401);next();}"
                    +guards+registration)
    assert rows(artifact)['/items']['code']['auth_evidence']['mode'] == 'unknown'
    assert 'security' not in artifact['OpenAPI/api.json']['paths']['/items']['get']


@pytest.mark.parametrize('module,factory,options,body', [
    ('express-jwt', 'expressjwt', '{credentialsRequired:false}', "if(!req.user)return res.sendStatus(401);next();"),
    ('express-jwt', 'expressjwt', '{}', 'next();'),
    ('cors', 'default', '{}', "if(!req.user)return res.sendStatus(401);next();"),
    ('passport', 'initialize', '{}', "if(!req.user)return res.sendStatus(401);next();"),
])
def test_replaced_library_factories_never_reuse_the_library_policy(module, factory, options, body):
    assignment = "lib=" if factory == 'default' else "lib."+factory+"="
    callee = 'lib' if factory == 'default' else 'lib.'+factory
    artifact = scan("function gate(req,res,next){"+body+"}let lib=require('"+module+"');"+
                    assignment+"()=>gate;app.get('/items',"+callee+"("+options+"),(req,res)=>res.end());")
    assert rows(artifact)['/items']['code']['auth_evidence']['mode'] == 'unknown'


@pytest.mark.parametrize('setup,callee', [
    ("const lib=require('express-jwt');const alias=lib;alias.expressjwt=()=>gate;", 'lib.expressjwt'),
    ("require('express-jwt').expressjwt=()=>gate;", "require('express-jwt').expressjwt"),
    ("import * as lib from 'express-jwt';lib.expressjwt=()=>gate;", 'lib.expressjwt'),
    ("import {expressjwt as factory} from 'express-jwt';factory=()=>gate;", 'factory'),
])
def test_library_namespace_aliases_and_imports_cannot_hide_factory_replacement(setup, callee):
    artifact = scan("function gate(req,res,next){if(!req.user)return res.sendStatus(401);next();}"+setup+
                    "app.get('/items',"+callee+"({credentialsRequired:false}),(req,res)=>res.end());")
    assert rows(artifact)['/items']['code']['auth_evidence']['mode'] == 'unknown'
