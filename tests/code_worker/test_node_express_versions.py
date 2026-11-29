import json

from sade_code_worker import node_sources
from sade_code_worker.scan.node.express_version import versions
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def test_workspace_lock_follows_installed_express_for_each_importer():
    workspace = {"packages": {"node_modules/express": {"version": "5.1.0"},
                              "packages/old/node_modules/express": {"version": "4.20.0"}}}
    package = json.dumps({"dependencies": {"express": "*"}})
    files = {"packages/new/package.json": package, "packages/old/package.json": package,
             "package-lock.json": json.dumps(workspace)}
    assert versions(files) == {"packages/old": 4, "packages/new": 5}
    assert "package-lock.json" in node_sources.source_paths(files, None, {"packages/new"}, {"packages/new"})


def test_range_without_lock_does_not_select_a_grammar():
    files = {"package.json": json.dumps({"dependencies": {"express": "^5.0.0"}})}
    assert not versions(files)
    files["yarn.lock"] = '"express@npm:^5.0.0":\n  version: 5.1.0\n'
    assert versions(files) == {".": 5}
    files["pnpm-lock.yaml"] = "importers:\n  .:\n    dependencies:\n      express:\n        version: 4.21.0\n"
    assert not versions(files)


def test_locked_express_five_does_not_promote_invalid_legacy_templates():
    files = {"package.json": json.dumps({"name": "test", "dependencies": {"express": "*"}}),
             "package-lock.json": json.dumps({"packages": {"node_modules/express": {"version": "5.1.0"}}}),
             "app.js": """
const app = require('express')();
app.get('/valid{/:id}', (req, res) => res.end());
app.get('/files/*rest', (req, res) => res.end());
app.get('/legacy/:id?', (req, res) => res.end());
app.get('/legacy/*', (req, res) => res.end());
app.listen(1234);
"""}
    snapshot = SourceSnapshot("test/app", "https://github.com/test/app", "a"*40, None, files)
    inv = scan_snapshot(snapshot, "test")["code_inventory.json"]
    assert {a["path"] for a in inv["apis"] if a.get("path")} == {"/valid", "/valid/{id}", "/files/{rest}"}
    assert any("Express 5" in issue["detail"] for issue in inv["scan"]["issues"])
