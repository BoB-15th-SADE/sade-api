"""Response-ending use handlers are prefix APIs, rather than ordinary middleware."""

import pytest

from sade_code_worker.scan.api_matching import match_target_api

from .test_node_express_auth import rows, scan


HEALTH = "app.get('/health',(req,res)=>res.end());\n"
TERMINAL = "async (req,res,next)=>{const {payload}=req.body; service.SubscribeEvents(payload); return res.status(200).json(payload)}"


def test_terminal_use_preserves_one_all_method_prefix_api_and_request_response_evidence(monkeypatch):
    from sade_code_worker.scan.ir.shadow import REPORTS

    monkeypatch.setenv("SADE_IR_SHADOW", "express")
    REPORTS.clear()
    artifacts = scan(HEALTH + "app.use('/app-events'," + TERMINAL + ");")
    apis = rows(artifacts)
    assert set(apis) == {"/health", "/app-events"}
    endpoint = apis["/app-events"]
    assert endpoint["method"] == "*"
    assert endpoint["code"]["match_kind"] == "prefix_handler"
    assert endpoint["code"]["line"] == 3
    body = endpoint["fields"]["request"]["body"]["content"][0]["schema"]
    assert body["properties"]["payload"]["state"] == "unresolved"
    assert endpoint["fields"]["responses"][0]["status_code"] == "200"
    assert endpoint["fields"]["response_evidence"]
    assert REPORTS and all(report["diffs"] == [] for report in REPORTS)
    doc = artifacts["OpenAPI/api.json"]
    assert "/app-events" not in doc["paths"]  # OpenAPI exact paths cannot express a use mount.
    index = artifacts["code_inventory.json"]["apis"].index(endpoint)
    assert doc["x-sade-prefix-handlers"] == [{"method": "*", "path": "/app-events", "inventory_index": index}]


@pytest.mark.parametrize("path", ["/app-events", "/app-events/", "/app-events/customer/created"])
@pytest.mark.parametrize("method", ["GET", "POST", "PATCH", "CONNECT"])
def test_prefix_receiver_matches_each_method_and_descendant(path, method):
    artifacts = scan(HEALTH + "app.use('/app-events'," + TERMINAL + ");")
    target, reason = match_target_api(method, path, artifacts["code_inventory.json"]["apis"], "api")
    assert (target, reason) == ({"method": "*", "path": "/app-events"}, None)


@pytest.mark.parametrize("path", ["/app-events-other", "/unrelated", "/app-event"])
def test_prefix_receiver_does_not_match_a_partial_segment(path):
    artifacts = scan(HEALTH + "app.use('/app-events'," + TERMINAL + ");")
    target, _ = match_target_api("POST", path, artifacts["code_inventory.json"]["apis"], "api")
    assert target is None


def test_prefix_handler_keeps_router_mount_and_array_paths():
    artifacts = scan(HEALTH + "const r=express.Router(); r.use(['/events','/hooks']," + TERMINAL + "); app.use('/api',r);")
    assert set(rows(artifacts)) == {"/health", "/api/events", "/api/hooks"}
    assert all(api["method"] == "*" and api["code"]["match_kind"] == "prefix_handler"
               for path, api in rows(artifacts).items() if path != "/health")


@pytest.mark.parametrize("registration", [
    "app.use(express.json());",
    "app.use('/events',(req,res,next)=>next());",
    "app.use('/events',(req,res,next)=>{if(!req.user)return res.sendStatus(403);next()});",
    "app.use('/events',(err,req,res,next)=>res.status(500).json({error:true}));",
    "app.use('/events',require('express-http-proxy')('http://backend:3000'));",
    "app.use('/events',(req,res,next)=>res.status(200));",
    "app.use('/events',(req,res,next)=>{if(enabled)res.json({ok:true})});",
    "app.use('/events',(req,res,next)=>{next();return res.json({ok:true})});",
    "app.use('/events',(req,res,next)=>{const done=next;done();return res.json({ok:true})});",
    "app.use('/events',(req,res,next)=>{schedule(()=>res.json({ok:true}))});",
    "app.use('/events',(req,res,next)=>res.sendFile('index.html'));",
    "app.use('/events',(req,res,next)=>{opaque(req,res,next);return res.json({ok:true})});",
    "function endpoint(req,res){return res.json({ok:true})} app.use('/events',endpoint.bind(null,{}));",
    "app.use('/events',opaque((req,res)=>res.json({ok:true})));",
])
def test_nonterminal_or_unproven_middleware_is_not_an_api(registration):
    assert set(rows(scan(HEALTH + registration))) == {"/health"}


def test_terminal_handler_becomes_a_database_entry():
    artifacts = scan(HEALTH + """
const mongoose=require('mongoose');
const Model=mongoose.model('item',new mongoose.Schema({id:String}));
app.use('/events',async(req,res)=>{await Model.findOne({id:req.body.id});return res.json({ok:true})});
""")
    entries = [edge["entry_api"] for edge in artifacts["code_flow.json"]["edges"]
               if edge["kind"] == "database_access" and edge.get("entry_api")]
    assert {"method": "*", "path": "/events"} in entries


def test_imported_terminal_handler_keeps_preceding_auth_middleware():
    artifacts = scan(HEALTH + "const p=require('passport'); const endpoint=require('./endpoint'); "
                     "app.use('/events',p.authenticate('jwt'),endpoint);",
                     {"endpoint.js": "module.exports=(request,response)=>response.json({ok:true});"})
    api = rows(artifacts)["/events"]
    assert api["code"]["auth_evidence"]["mode"] == "required"
    assert api["code"]["match_kind"] == "prefix_handler"


def test_no_path_terminal_handler_is_a_root_prefix():
    artifacts = scan("app.use((req,res)=>res.json({ok:true}));")
    assert list(rows(artifacts)) == ["/"]
    assert match_target_api("POST", "/any/descendant", artifacts["code_inventory.json"]["apis"], "api")[0] == {
        "method": "*", "path": "/",
    }


@pytest.mark.parametrize("registration", [
    "function endpoint(req,res){return res.json({ok:true})} endpoint=opaque;app.use('/events',endpoint);",
    "const handlers=[(req,res)=>res.json({ok:true})];handlers[0]=opaque;app.use('/events',handlers);",
    "app.use('/events',(req,res,next)=>{const res=other;return res.json({ok:true})});",
    "app.use('/events',(req,res,next)=>{res.status(403);return res.json({error:true})});",
])
def test_stale_or_shadowed_response_proof_is_not_an_api(registration):
    assert set(rows(scan(HEALTH + registration))) == {"/health"}


def test_log_mapping_uses_the_declared_prefix_instead_of_creating_a_shadow_api():
    from sade_analysis_worker.mapping import MappingInputs, build_results

    artifacts = scan(HEALTH + "app.use('/events'," + TERMINAL + ");")
    start, end = "2026-12-10T00:00:00Z", "2026-12-10T01:00:00Z"
    inventory, _ = build_results(MappingInputs(
        run_id="prefix-test", code_inventory=artifacts["code_inventory.json"], code_flow=artifacts["code_flow.json"],
        generated_specs=(artifacts["OpenAPI/api.json"],),
        log_inventory={"sade.window": {"from": start, "to": end}, "sade.apis": [{
            "sade.service": "api", "http.request.method": "POST", "sade.path_template": "/events/created",
            "sade.calls": 2, "sade.status_counts": {"200": 2}, "sade.first_seen": start, "sade.last_seen": end,
        }]},
    ))
    assert {api["sade.api_key"] for api in inventory["sade.apis"]} == {"api:GET:/health", "api:*:/events"}


def test_unselected_example_application_does_not_add_a_prefix_api():
    import json

    artifacts = scan(HEALTH + "app.use('/events'," + TERMINAL + ");", {
        "package.json": json.dumps({"name": "api", "scripts": {"start": "node app.js"}, "dependencies": {"express": "4"}}),
        "example.js": "const app=require('express')();app.use('/',(req,res)=>res.json({example:true}));app.listen(3001);",
    })
    assert set(rows(artifacts)) == {"/health", "/events"}


def test_nested_package_uses_its_start_script_instead_of_the_unselected_main_example():
    import json
    from .test_node_scan import _scan

    artifacts = _scan({
        "worker/package.json": json.dumps({"name": "worker", "main": "index.js", "scripts": {
            "start": "NODE_ENV=prod nodemon src/index.js", "dev": "NODE_ENV=dev nodemon src/index.js",
        }, "dependencies": {"express": "4"}}),
        "worker/index.js": "const app=require('express')();app.use('/',(req,res)=>res.json({example:true}));app.listen(3001);",
        "worker/src/index.js": "const app=require('express')();app.use('/events'," + TERMINAL + ");app.listen(3000);",
    }, profiles={"worker": ["dev"]})
    assert [(api["service"]["name"], api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]] == [
        ("worker", "*", "/events"),
    ]
