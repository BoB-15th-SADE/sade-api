"""Preceding Express route layers keep the DB calls their paths can actually reach."""

import json

import pytest

from .test_node_express_auth import scan
from .test_node_scan import _apis, _scan


@pytest.mark.parametrize("reverse", [False, True], ids=["category-first", "id-first"])
def test_disjoint_routes_keep_their_own_database_entries_and_shared_repository_call(reverse):
    routes = [
        "app.get('/category/:type',async(req,res)=>res.json(await service.GetByCategory(req.params.type)));",
        "app.get('/:id',async(req,res)=>res.json(await service.GetById(req.params.id)));",
    ]
    if reverse:
        routes.reverse()
    routes.append("app.get('/shared/:id',async(req,res)=>res.json(await service.GetById(req.params.id)));")
    files = {
        "package.json": json.dumps({"name": "catalog", "scripts": {"start": "node app.js"},
                                    "dependencies": {"express": "4", "mongoose": "8"}}),
        "app.js": "const app=require('express')();require('./routes')(app);app.listen(3000);",
        "routes.js": "const Service=require('./service');\nmodule.exports=app=>{const service=new Service();\n"
                     + "\n".join(routes) + "\n};",
        "service.js": """const Repository=require('./repository');
module.exports=class Service{constructor(){this.repository=new Repository();}
async GetByCategory(type){return await this.repository.FindByCategory(type);}
async GetById(id){return await this.repository.FindById(id);}
};""",
        "repository.js": """const db=require('mongoose');const Item=db.model('Item',new db.Schema({type:String}));
module.exports=class Repository{
async FindByCategory(type){return await Item.find({type});}
async FindById(id){return await Item.findById(id);}
};""",
    }
    expected = {("/category/{type}", 3), ("/{id}", 4), ("/shared/{id}", 4)}
    for _ in range(2):
        artifacts = _scan(files)
        edges = [edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "database_access"]
        assert len(edges) == len(expected)
        assert {(edge["entry_api"]["path"], edge["evidence"][0]["line"]) for edge in edges} == expected
        apis = _apis(artifacts)
        for edge in edges:
            api = apis[("catalog", "GET", edge["entry_api"]["path"])]
            assert edge["evidence"][0]["file"] == "repository.js"
            assert edge["via"][0] == {"file": api["code"]["file"], "line": api["code"]["line"]}


@pytest.mark.parametrize("prior", ["/:kind/:value", "/category/:type?", "/category/*", "/category/:type(.*)"])
def test_overlapping_or_unproven_predecessor_paths_still_keep_their_database_calls(prior):
    artifacts = scan("const Item=require('./model');\n"
                     "app.get('" + prior + "',async(req,res,next)=>{await Item.find({});next()});\n"
                     "app.get('/category/:type',(req,res)=>res.json({ok:true}));", {
                         "model.js": "const db=require('mongoose');module.exports=db.model('Item',new db.Schema({type:String}));",
                     })
    assert any(edge.get("entry_api") == {"method": "GET", "path": "/category/{type}"}
               and edge["kind"] == "database_access" for edge in artifacts["code_flow.json"]["edges"])


def test_express_four_end_anchor_is_not_a_proof_of_disjoint_segment_counts():
    artifacts = scan("const Item=require('./model');\n"
                     "app.get('/foo/$',async(req,res,next)=>{await Item.find({});next()});\n"
                     "app.get('/:id',(req,res)=>res.json({ok:true}));", {
                         "model.js": "const db=require('mongoose');module.exports=db.model('Item',new db.Schema({type:String}));",
                     })
    assert any(edge.get("entry_api") == {"method": "GET", "path": "/{id}"}
               and edge["kind"] == "database_access" for edge in artifacts["code_flow.json"]["edges"])
