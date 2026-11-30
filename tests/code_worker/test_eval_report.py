"""devtools/eval_report.py: API identification against a spec, call targets and taint against labels."""

import json
import textwrap
from pathlib import Path

from sade_code_worker.devtools.eval_report import score

SPEC = """
openapi: 3.0.0
servers: [{url: http://localhost:8080/app/api}]
paths:
  /users/{id}: {get: {}}
  /users: {post: {}}
  /health: {get: {}}
"""


def _project(root: Path) -> None:
    (root / "src/main/java/demo").mkdir(parents=True)
    (root / "pom.xml").write_text("<project><artifactId>demo</artifactId></project>", encoding="utf-8")
    (root / "openapi.yml").write_text(SPEC, encoding="utf-8")
    (root / "src/main/java/demo/Users.java").write_text(textwrap.dedent("""
        package demo;
        import org.springframework.web.bind.annotation.*;
        @lombok.extern.slf4j.Slf4j
        @RestController @RequestMapping("/api")
        public class Users {
            @GetMapping("/users/{userId}") String one(@PathVariable String userId) { return ""; }
            @PostMapping("/users") String add(@RequestParam String email) { log.info(email); return ""; }
            @GetMapping("/debug") String debug() { return ""; }
        }
        """), encoding="utf-8")


def test_scores_each_part_on_its_own(tmp_path: Path):
    root = tmp_path / "demo"
    _project(root)
    labels = tmp_path / "labels"
    labels.mkdir()
    (labels / "demo.json").write_text(json.dumps([
        {"api": "POST /api/users", "field": "email", "sink": "log"},
        {"api": "POST /api/users", "field": "email", "sink": "database"}]), encoding="utf-8")
    project = {"name": "demo", "split": "dev", "language": "java", "commit": None, "spec": {"path": "openapi.yml"}}
    report = score(project, root, None, {}, labels)
    api = report["api_identification"]
    # the server base path (/app/api, here written below /api) and the parameter name do not matter;
    # /debug is not in the spec, /health is not found
    assert (api["tp"], api["fp"], api["fn"]) == (2, 1, 1)
    assert api["fp_apis"] == ["GET /api/debug"] and api["fn_operations"] == ["GET /health"]
    assert "java" in report["call_targets"]
    taint = report["taint"]
    assert (taint["tp"], taint["fp"], taint["fn"], taint["undetermined"]) == (1, 0, 1, 0)


def test_a_project_without_a_checkout_or_spec_is_reported_not_guessed(tmp_path: Path):
    project = {"name": "absent", "split": "eval", "language": "node", "commit": None, "spec": {"shared": "common-spec"}}
    assert score(project, tmp_path / "absent", None, {}, None)["missing"] == "no checkout"
    root = tmp_path / "demo"
    _project(root)
    report = score({**project, "name": "demo"}, root, None, {}, None)
    assert report["api_identification"] == {"skipped": "shared spec common-spec not given (--specs)"}
    assert report["taint"]["labels"] is None
