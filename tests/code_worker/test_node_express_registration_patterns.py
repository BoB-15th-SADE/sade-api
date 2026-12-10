"""Express router registration from statically known configuration tables."""

import pytest

from .test_node_express_auth import rows, scan


REGISTER = "(r) => { r.get('/fabricated', send); return r; }"
CAPTURED_REGISTRATION = REGISTER.replace("r.get(", "app.get(")
INITIAL = ", seed"


def test_reduce_registers_each_definition_on_the_mounted_router():
    artifacts = scan("""
app.get('/health', (req, res) => res.end());
const defs = [
    {method: 'get', path: '/one', handler: (req, res) => res.json({id: 1})},
    {method: 'post', path: '/two', handler: (req, res) => res.status(201).end()},
];
const router = defs.reduce((r, d) => {
    r[d.method]('/v1' + d.path, d.handler);
    return r;
}, express.Router());
app.use('/api', router);
""")
    apis = rows(artifacts)
    assert set(apis) == {"/health", "/api/v1/one", "/api/v1/two"}
    paths = artifacts["OpenAPI/api.json"]["paths"]
    assert set(paths["/api/v1/one"]) == {"get"}
    assert set(paths["/api/v1/two"]) == {"post"}
    reply = apis["/api/v1/one"]["fields"]["responses"][0]
    assert reply["body"]["content"][0]["schema"]["properties"] == {"id": {"type": "integer"}}
    assert "201" in paths["/api/v1/two"]["post"]["responses"]


def test_reduce_binds_the_index_and_array_in_an_imported_reducer():
    artifacts = scan("""
app.get('/health', (req, res) => res.end());
const {table: config, register: attach} = require('./routes');
const router = config.reduce(attach, express.Router());
app.use('/api', router);
""", {"routes.js": """
exports.table = ['/one', '/two'];
exports.register = (r, path, index, table) =>
    r.get(`/${table.length}/${index}${path}${table[0]}`, (req, res) => res.end());
"""})
    assert set(rows(artifacts)) == {"/health", "/api/2/0/one/one", "/api/2/1/two/one"}


def test_reduce_mounts_a_directly_constructed_router_via_local_aliases():
    artifacts = scan("""
const {Router: createRouter} = require('express');
const original = new createRouter();
const seed = original;
const router = ['/items'].reduce((r, path) => r.get(path, (req, res) => res.end()), seed);
app.use('/api', router);
""")
    assert set(rows(artifacts)) == {"/api/items"}


@pytest.mark.parametrize(("setup", "receiver", "reducer", "initial"), [
    ("", "runtimeDefs", REGISTER, INITIAL),
    ("", "[loadDefinitions()]", REGISTER, INITIAL),
    ("", "[1, ...runtimeDefs]", REGISTER, INITIAL),
    ("", "[1, , 2]", REGISTER, INITIAL),
    ("const items = [1]; const alias = items; alias.push(2);", "items", REGISTER, INITIAL),
    ("const items = [1]; items[0] = 2;", "items", REGISTER, INITIAL),
    ("const items = [1]; items[0] += 2;", "items", REGISTER, INITIAL),
    ("const items = [1]; items[0]++;", "items", REGISTER, INITIAL),
    ("const items = [1]; delete items[0];", "items", REGISTER, INITIAL),
    ("let items = [1]; items = runtimeDefs;", "items", REGISTER, INITIAL),
    ("async function makeDefs() { return [1]; }", "makeDefs()", REGISTER, INITIAL),
    ("async function makeDefs() { return [1]; } const items = makeDefs();", "items", REGISTER, INITIAL),
    pytest.param("", "[" + ",".join(["1"] * 201) + "]", REGISTER, INITIAL, id="oversized"),
    ("", "[1]", "async " + REGISTER, INITIAL),
    ("", "[1]", "function* (r) { app.get('/fabricated', send); return r; }", INITIAL),
    ("", "[1]", REGISTER.replace("(r)", "(r, item = 1)"), INITIAL),
    ("", "[1]", REGISTER.replace("(r)", "(r, ...items)"), INITIAL),
    (f"const add = {REGISTER};", "[1]", "add.bind(null)", INITIAL),
    (f"let add = {REGISTER}; add = opaque;", "[1]", "add", INITIAL),
    (f"let add = {REGISTER}; add &&= opaque;", "[1]", "add", INITIAL),
    ("function add(r) { r.get('/fabricated', send); return r; } add &&= opaque;", "[1]", "add", INITIAL),
    ("", "[seed, 1]", REGISTER, ""),
    ("", "[1]", REGISTER, ", unknownRouter"),
    ("", "[1]", "opaque", INITIAL),
    ("", "runtimeDefs", CAPTURED_REGISTRATION, INITIAL),
    ("", "runtimeDefs", f"flag ? {CAPTURED_REGISTRATION} : {CAPTURED_REGISTRATION}", INITIAL),
    (f"const first = {CAPTURED_REGISTRATION}; const second = {CAPTURED_REGISTRATION};",
     "runtimeDefs", "flag ? first : second", INITIAL),
    ("", "[1]", f"opaqueFactory({CAPTURED_REGISTRATION})", INITIAL),
    ("", "[1]", f"opaqueFactory({CAPTURED_REGISTRATION}).attach", INITIAL),
    (f"const hooks = {{ attach: {CAPTURED_REGISTRATION} }};", "runtimeDefs", "hooks.attach", INITIAL),
    ("const hooks = { attach(r) { app.get('/fabricated', send); return r; } };",
     "runtimeDefs", "hooks.attach", INITIAL),
    (f"const hooks = {{ attach: {CAPTURED_REGISTRATION} }}; const bound = hooks.attach.bind(null);",
     "runtimeDefs", "bound", INITIAL),
    ("", "[1]", "(r) => { if (true) return r; r.get('/fabricated', send); return r; }", INITIAL),
    ("", "[1]", "(r) => { if (flag) throw Error(); r.get('/fabricated', send); return r; }", INITIAL),
    ("", "[1]", "(r) => { try {} catch (e) { r.get('/fabricated', send); } return r; }", INITIAL),
    ("async function add(value) { value.get('/fabricated', send); return value; }", "[1]", "(r) => add(r)", INITIAL),
    (f"async function makeReducer() {{ return {REGISTER}; }} const add = makeReducer();", "[1]", "add", INITIAL),
    (f"async function makeReducer(fn) {{ return fn; }} const add = makeReducer({REGISTER});", "[1]", "add", INITIAL),
])
def test_unresolved_reduce_does_not_interpret_the_callback(setup, receiver, reducer, initial):
    artifacts = scan(f"""
const send = (req, res) => res.end();
app.get('/health', send);
const seed = express.Router();
app.use('/seed', seed);
{setup}
const router = {receiver}.reduce({reducer}{initial});
app.use('/api', router);
""")
    assert set(rows(artifacts)) == {"/health"}
    issues = artifacts["code_inventory.json"]["scan"]["issues"]
    assert any(issue["code"] == "API_MAPPING_UNRESOLVED" and "reduce" in issue["detail"] for issue in issues)


@pytest.mark.parametrize("initial", ["makeSeed()", "alias"])
def test_reduce_does_not_treat_an_async_factory_result_as_a_router(initial):
    artifacts = scan("""
app.get('/health', (req, res) => res.end());
async function makeSeed() { return express.Router(); }
const seed = makeSeed();
const alias = seed;
const router = ['/invalid'].reduce((r, path) => r.get(path, (req, res) => res.end()), INITIAL);
app.use('/api', router);
""".replace("INITIAL", initial))
    assert set(rows(artifacts)) == {"/health"}
    issues = artifacts["code_inventory.json"]["scan"]["issues"]
    assert any(issue["code"] == "API_MAPPING_UNRESOLVED" and "reduce" in issue["detail"] for issue in issues)


@pytest.mark.parametrize(("load_reducer", "export_reducer"), [
    ("const {attach} = require('./routes');", "exports.attach = "),
    ("const hooks = require('./routes'); const attach = hooks.attach;", "exports.attach = "),
    ("import {attach} from './routes';", "export const attach = "),
])
def test_unresolved_reduce_does_not_run_an_imported_reducer(load_reducer, export_reducer):
    artifacts = scan(load_reducer + """
app.get('/health', (req, res) => res.end());
const {router} = require('./shared');
app.use('/shared', router);
app.use('/api', runtimeDefs.reduce(attach, express.Router()));
""", {
        "shared.js": "exports.router = require('express').Router();",
        "routes.js": export_reducer + """(r) => {
    const {router} = require('./shared');
    router.get('/fabricated', (req, res) => res.end());
    return r;
};""",
    })
    assert set(rows(artifacts)) == {"/health"}
    issues = artifacts["code_inventory.json"]["scan"]["issues"]
    assert any(issue["code"] == "API_MAPPING_UNRESOLVED" and "reduce" in issue["detail"] for issue in issues)


def test_unknown_reduce_result_never_mounts_the_initial_router_or_continues_reducing():
    artifacts = scan("""
const send = (req, res) => res.end();
app.get('/health', send);
const seed = express.Router();
app.use('/seed', seed);
const router = [1, 2].reduce((r, item) => {
    r.get('/iteration-' + item, send);
    r.get('/leaf', send);
    return r.get('setting');
}, seed);
app.use('/api', router);
""")
    assert "/seed/iteration-1" in rows(artifacts)
    assert "/seed/iteration-2" not in rows(artifacts)
    assert "/api/leaf" not in rows(artifacts)
    issues = artifacts["code_inventory.json"]["scan"]["issues"]
    assert any(issue["code"] == "API_MAPPING_UNRESOLVED" and "reduce" in issue["detail"] for issue in issues)
