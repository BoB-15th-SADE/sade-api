"""Nested Node startup scripts load only their own selected dotenv settings."""

import json

import pytest

from .test_node_scan import _apis, _database_edges, _nested, _scan


def _service(name, port, database_port):
    return {
        "package.json": json.dumps({
            "name": name,
            "main": "index.js",
            "scripts": {"start": "NODE_ENV=prod nodemon src/index.js", "dev": "NODE_ENV=dev nodemon src/index.js"},
            "dependencies": {"express": "4", "mongoose": "8", "dotenv": "16"},
        }),
        "index.js": """
const app = require('express')();
app.get('/example', (req, res) => res.send('Hello'));
app.listen(3000);
""",
        "src/config.js": """
const dotEnv = require('dotenv');
if (process.env.NODE_ENV !== 'prod') {
    const file = `./.env.${process.env.NODE_ENV}`;
    dotEnv.config({path: file});
} else {
    dotEnv.config();
}
module.exports = {PORT: process.env.PORT, DB_URL: process.env.MONGODB_URI};
""",
        "src/index.js": """
const {PORT, DB_URL} = require('./config');
const mongoose = require('mongoose');
mongoose.connect(DB_URL);
const Record = mongoose.model('Record', new mongoose.Schema({slug: String}));
const app = require('express')();
app.get('/records', async (req, res) => res.json(await Record.find()));
app.listen(PORT);
""",
        ".env.dev": f"PORT={port}\nMONGODB_URI=mongodb://{name}.test.invalid:{database_port}/{name}_dev\n",
    }


@pytest.fixture
def nested_services():
    return _nested({}, **{"services/catalog": _service("catalog", 8101, 27018),
                          "services/orders": _service("orders", 8102, 27019)})


def test_nested_launch_scripts_resolve_each_dev_database(nested_services):
    artifacts = _scan(nested_services, profiles={"catalog": ["dev"], "orders": ["dev"]})
    apis = _apis(artifacts)
    assert set(apis) == {("catalog", "GET", "/records"), ("orders", "GET", "/records")}
    profiles = artifacts["code_inventory.json"]["active_profiles"]
    for name in ("catalog", "orders"):
        root = f"services/{name}"
        assert apis[(name, "GET", "/records")]["code"]["file"] == f"{root}/src/index.js"
        assert profiles[root]["service"] == name
        assert profiles[root]["profiles"] == profiles[root]["requested_profiles"] == ["dev"]

    assert _database_edges(artifacts) == {("catalog", "catalog.test.invalid", "resolved"),
                                         ("orders", "orders.test.invalid", "resolved")}
    flow = artifacts["code_flow.json"]
    accesses = [edge for edge in flow["edges"] if edge["kind"] == "database_access" and edge.get("entry_api")]
    assert len(accesses) == 2
    for edge in accesses:
        name = flow["nodes"][edge["from"]]["name"]
        target = flow["nodes"][edge["to"]]
        source = f"services/{name}/src/index.js"
        assert edge["entry_api"] == {"method": "GET", "path": "/records"}
        assert (target["system"], target["name"], target["port"]) == (
            "mongodb", f"{name}_dev", {"catalog": 27018, "orders": 27019}[name])
        assert {"file": source, "line": 4} in target["evidence"]
        assert {"file": source, "line": 7} in edge["evidence"]


@pytest.mark.parametrize("orders_profile", ["prod", "staging"])
def test_missing_selected_dotenv_does_not_use_another_profiles_values(nested_services, orders_profile):
    artifacts = _scan(nested_services, profiles={"catalog": ["dev"], "orders": [orders_profile]})
    profiles = artifacts["code_inventory.json"]["active_profiles"]
    assert profiles["services/catalog"]["profiles"] == ["dev"]
    assert profiles["services/orders"]["profiles"] == [orders_profile]

    flow = artifacts["code_flow.json"]
    accesses = {flow["nodes"][edge["from"]]["name"]: edge for edge in flow["edges"]
                if edge["kind"] == "database_access" and edge.get("entry_api") == {"method": "GET", "path": "/records"}}
    assert set(accesses) == {"catalog", "orders"}
    catalog, orders = accesses["catalog"], accesses["orders"]
    assert catalog["resolution"] == "resolved"
    target = flow["nodes"][catalog["to"]]
    assert (target["host"], target["name"]) == ("catalog.test.invalid", "catalog_dev")
    assert (orders["to"], orders["resolution"]) == (None, "unresolved")
