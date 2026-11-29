"""Every Node.js scenario's artifacts against the JSON Schema contracts the downstream jobs (sensitive_classify,
mapping) validate with — stricter than scan/contract_validation.py."""

import sys
from pathlib import Path

import pytest

from sade_code_worker.analysis.sensitive.pipeline import analyze
from sade_code_worker.analysis.sensitive.validation import validate, validate_bundle, validate_flow

sys.path.insert(0, str(Path(__file__).parent))     # the scenarios live in the sibling test modules

from test_node_privacy import EXPRESS as PRIVACY_EXPRESS, NEST as PRIVACY_NEST, _taint  # noqa: F401
from test_node_scan import EXPRESS, FLOWS, NEST, SPRING, _nest_app, _scan
from test_node_fastify import MONOREPO as FASTIFY_MONOREPO
from test_node_fastify_factories import MONOREPO as FASTIFY_FACTORIES, REAL as FASTIFY_TABLE
from test_node_fastify_real import FILES as FASTIFY_ZOD
from .test_node_fastify_round4 import FILES as FASTIFY_WRAPPER

SCENARIOS = {
    "express": EXPRESS,
    "nest": NEST,
    "flows": FLOWS,
    "mixed": {**SPRING, **{"web-api/" + path: text for path, text in EXPRESS.items()}},
    "privacy_express": PRIVACY_EXPRESS,
    "privacy_nest": PRIVACY_NEST,
    "providers": _nest_app(providers="{ provide: ItemRepository, useClass: PrismaItemRepository }"),
    # a route whose handler is a library middleware: no response is known (null, never an empty list)
    "fastify_monorepo": FASTIFY_MONOREPO,
    "fastify_factories": FASTIFY_FACTORIES,
    "fastify_table": FASTIFY_TABLE,
    "fastify_zod": FASTIFY_ZOD,
    "fastify_wrapper": FASTIFY_WRAPPER,
    "no_response": {"package.json": '{"name": "c", "dependencies": {"express": "4", "cors": "2"}}',
                    "app.js": "const express = require('express');\nconst cors = require('cors');\n"
                              "const app = express();\napp.options('*', cors());\napp.listen(1);\n"},
}


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_node_artifacts_pass_the_json_schema_contracts(name):
    artifacts = _scan(SCENARIOS[name])
    validate("inventory", artifacts["code_inventory.json"])
    validate_flow(artifacts["code_flow.json"], [])
    for key, document in artifacts.items():
        if key.startswith("OpenAPI/"):
            validate("openapi", document)


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_node_artifacts_are_accepted_by_the_sensitive_classification_input_check(name):
    """validate_bundle is what sensitive_classify runs first: the JSON schemas plus the cross-document rules (a
    destination-less edge needs an issue at /edges/{index}, every unresolved value a covering issue, ...)."""
    artifacts = _scan(SCENARIOS[name])
    bundle = dict(inventory=artifacts["code_inventory.json"], flow=artifacts["code_flow.json"],
                  openapi={key[len("OpenAPI/"):-len(".json")]: value for key, value in artifacts.items()
                           if key.startswith("OpenAPI/")})
    validate_bundle(bundle)
    report, _ = analyze(bundle, {}, "2026-11-27T00:00:00Z")
    assert report["status"] in ("completed", "partial")
