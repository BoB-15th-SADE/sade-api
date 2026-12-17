"""A field name a person saved in Data Types is reported as declared, in every language's privacy taint.

A bare `name` on a class that does not name a person (ItemRequest) is not personal by the built-in rules; once a
person saves a field rule for `name`, the same field is a `name` source. Hand-written examples only."""
import json

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

SAVED = {"custom_rules": [{"type_id": "name", "mode": "field", "names": ["name"], "enabled": True}]}


def _findings(files, rules):
    snapshot = SourceSnapshot("acme/shop-api", "https://github.com/acme/shop-api", "a" * 40, None, files,
                              php_paths=frozenset(p for p in files if p.endswith((".php", "composer.json"))))
    artifacts = scan_snapshot(snapshot, "scan-1", sensitive_rules=rules)
    api = next(a for a in artifacts["code_inventory.json"]["apis"] if a["path"] in ("/items", "/api/items"))
    return {(f["source"]["field"], tuple(f["source"]["types"]), f["sink"]["kind"]) for f in api["code"]["privacy_taint"]["findings"]}


JAVA = {
    "pom.xml": "<project><artifactId>shop</artifactId></project>",
    "src/main/java/shop/ItemRequest.java": """package shop;
public class ItemRequest {
    private String name; private String email;
    public String getName() { return name; } public String getEmail() { return email; }
}
""",
    "src/main/java/shop/ItemController.java": """package shop;
import org.springframework.web.bind.annotation.*;
import org.slf4j.*;
@RestController
public class ItemController {
    private static final Logger log = LoggerFactory.getLogger(ItemController.class);
    @PostMapping("/items")
    public String create(@RequestBody ItemRequest req) {
        log.info("item {} {}", req.getName(), req.getEmail());
        return "ok";
    }
}
""",
}

KOTLIN = {
    "pom.xml": "<project><artifactId>shop</artifactId></project>",
    "src/main/kotlin/shop/ItemController.kt": """package shop
import org.springframework.web.bind.annotation.*
import org.slf4j.LoggerFactory
class ItemRequest(val name: String, val email: String)
@RestController
class ItemController {
    private val log = LoggerFactory.getLogger(ItemController::class.java)
    @PostMapping("/items")
    fun create(@RequestBody r: ItemRequest): String {
        log.info("{} {}", r.name, r.email)
        return "ok"
    }
}
""",
}

PYTHON = {
    "requirements.txt": "fastapi\nuvicorn\n",
    "app/__init__.py": "",
    "app/main.py": """import logging

from fastapi import FastAPI
from pydantic import BaseModel

log = logging.getLogger(__name__)
app = FastAPI()


class ItemRequest(BaseModel):
    name: str
    email: str


@app.post("/items")
def create(body: ItemRequest):
    log.info(body.name)
    log.info(body.email)
    return {"ok": True}
""",
}

PHP = {
    "composer.json": '{"name": "acme/shop-api", "require": {"laravel/framework": "^11"}}',
    "bootstrap/app.php": "<?php\nreturn Application::configure(basePath: dirname(__DIR__))"
                         "->withRouting(api: __DIR__.'/../routes/api.php')->create();\n",
    "routes/api.php": "<?php\nuse App\\Http\\Controllers\\ItemController;\n"
                      "Route::post('/items', [ItemController::class, 'store']);\n",
    "app/Http/Controllers/ItemController.php": """<?php
namespace App\\Http\\Controllers;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Log;
class ItemController {
    public function store(Request $request) {
        $data = $request->validate(['name' => 'string', 'email' => 'email']);
        Log::info('item', ['name' => $data['name'], 'email' => $data['email']]);
        return response()->json(['ok' => true]);
    }
}
""",
}

NODE = {
    "package.json": json.dumps({"name": "shop-api", "dependencies": {"express": "4", "winston": "3"}}),
    "src/app.js": (
        "const express = require('express');\nconst winston = require('winston');\n"
        "const logger = winston.createLogger({});\nconst app = express();\n"
        "app.post('/items', (req, res) => {\n"
        "  const { name, email } = req.body;\n"
        "  logger.info(`item ${name}`);\n  logger.info(`by ${email}`);\n"
        "  res.status(201).end();\n"
        "});\n"
        "app.listen(3000);\n"),
}


@pytest.mark.parametrize("files", [JAVA, KOTLIN, PYTHON, PHP, NODE], ids=["java", "kotlin", "python", "php", "node"])
def test_a_saved_name_rule_reports_name_outside_a_person_type(files, monkeypatch):
    monkeypatch.setenv("SADE_LANG_PYTHON", "1")
    default = _findings(files, None)
    assert ("email", ("email",), "log") in default, default          # the scan reached the sink
    assert not any(field == "name" for field, _, _ in default), default
    saved = _findings(files, SAVED)
    assert ("name", ("name",), "log") in saved, saved
    assert saved - {("name", ("name",), "log")} == default


def test_a_saved_rule_for_another_name_leaves_name_out(monkeypatch):
    monkeypatch.setenv("SADE_LANG_PYTHON", "1")
    other = {"custom_rules": [{"type_id": "name", "mode": "field", "names": ["title"], "enabled": True}]}
    assert _findings(JAVA, other) == _findings(JAVA, None)


# An exact rule: its names match only as the whole field name (case, `_`, `-` ignored), never as compound names.
EXACT = {"custom_rules": [], "builtin_overrides": {"builtin:email:field": {"names": ["email"], "exact": True}}}
LOOSE = {"custom_rules": [], "builtin_overrides": {"builtin:email:field": {"names": ["email"]}}}

SPRING_EXACT = {
    "pom.xml": "<project><artifactId>shop</artifactId></project>",
    "src/main/java/shop/ItemRequest.java": """package shop;
public class ItemRequest {
    private String email; private String userEmail;
    public String getEmail() { return email; } public String getUserEmail() { return userEmail; }
}
""",
    "src/main/java/shop/ItemController.java": """package shop;
import org.springframework.web.bind.annotation.*;
import org.slf4j.*;
@RestController
public class ItemController {
    private static final Logger log = LoggerFactory.getLogger(ItemController.class);
    @PostMapping("/items")
    public String create(@RequestBody ItemRequest req) {
        log.info("item {} {}", req.getEmail(), req.getUserEmail());
        return "ok";
    }
}
""",
}


def test_an_exact_rule_starts_a_spring_flow_from_email_but_not_from_user_email():
    loose = _findings(SPRING_EXACT, LOOSE)
    assert ("email", ("email",), "log") in loose, loose
    assert ("userEmail", ("email",), "log") in loose, loose      # a compound name of `email`
    exact = _findings(SPRING_EXACT, EXACT)
    assert ("email", ("email",), "log") in exact, exact
    assert not any(field == "userEmail" for field, _, _ in exact), exact
