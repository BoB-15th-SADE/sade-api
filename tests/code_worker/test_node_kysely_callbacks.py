from .test_node_scan import _app, _scan


def test_kysely_scoped_execution_binds_the_database_to_each_callback():
    files = _app("orders", deps={"express": "4", "kysely": "0.28", "pg": "8"})
    files["app.js"] = """
const {Kysely, PostgresDialect} = require('kysely');
const {Pool} = require('pg');
const unused = new Pool({host:'unrelated',database:'other'});
const db = new Kysely({dialect: new PostgresDialect({pool: new Pool({host:'db',database:'orders'})})});
const app = require('express')();
app.post('/tx', async (req,res) => db.transaction().execute(async trx =>
  trx.insertInto('audit').values({id:1}).execute()));
const lookup = async conn => conn.selectFrom('orders').selectAll().execute();
app.get('/connection', (req,res) => db.connection().execute(lookup));
app.get('/other', (req,res) => req.other.execute(() => db.deleteFrom('private').execute()));
app.listen(3000);
"""
    flow = _scan(files)["code_flow.json"]
    edges = flow["edges"]
    assert {flow["nodes"][e["to"]]["host"] for e in edges
            if e["kind"] == "database_access" and e.get("entry_api")} == {"db"}
    assert sorted((e["entry_api"]["path"], e["database"]["operation"], e["database"]["tables"][0]["name"])
                  for e in edges if e["kind"] == "database_access" and e.get("entry_api")) == [
        ("/connection", "read", "orders"), ("/tx", "write", "audit")]
