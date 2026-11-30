import json
import tempfile

from sade_code_worker.analysis.sensitive.validation import validate
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


REPO = "example/orders"
COMMIT = "a" * 40
CI_PATH = ".sade-ci/sade-build-evidence.json"
CD_PATH = ".sade-ci/deploy-42/sade-build-evidence.json"


def generic_report():
    return {"schema_version": 3, "source": {"repo": REPO, "commit": COMMIT},
            "service": "orders", "build": {"build_id": "run-42", "sha256": "b" * 64},
            "dependencies": [{"name": "express", "version": "5.1.0"}]}


def test_generic_evidence_links_non_jvm_build_and_observation_by_digest_and_id(tmp_path, monkeypatch):
    # The Node source materializer expects a physical path on macOS as well as Linux.
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path.resolve()))
    ci = generic_report()
    cd = {**ci, "capture": {"environment": "prod", "deployment_version": "v1", "observed_at": "2026-11-30T12:00:00Z"},
          "registered_routes": [{"method": "GET", "path": "/orders/{id}"}]}
    files = {
        "package.json": '{"name":"orders","dependencies":{"express":"^4"}}',
        "app.js": "const express = require('express');\nconst app = express();\n"
                  "app.get('/orders/:id', (req, res) => res.send('ok'));\napp.listen(8080);\n",
        "deploy/prod/nginx.conf": "server {\n  listen 443 ssl;\n  server_name shop.example.com;\n"
                                  "  location /shop/ { proxy_pass http://orders:8080/; }\n}\n",
        CI_PATH: json.dumps(ci), CD_PATH: json.dumps(cd),
    }

    def scan():
        inventory = scan_snapshot(SourceSnapshot(REPO, f"https://github.com/{REPO}", COMMIT, None, files),
                                  "generic-evidence")["code_inventory.json"]
        validate("inventory", inventory)
        return inventory

    inventory = scan()
    evidence = {item["file"]: item for item in inventory["build_evidence"]}
    assert evidence[CI_PATH]["dependencies"] == ci["dependencies"]
    assert evidence[CD_PATH]["ci_build_match"] == "match"
    api = next(row for row in inventory["apis"] if row["path"] == "/orders/{id}")
    assert api["exposure"]["urls"][0]["route_status"] == "deployed"

    cd["build"] = {**cd["build"], "build_id": "run-43"}
    files[CD_PATH] = json.dumps(cd)
    assert "DEPLOYMENT_BUILD_MISMATCH" in {issue["code"] for issue in scan()["scan"]["issues"]}
