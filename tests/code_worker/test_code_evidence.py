"""code_evidence.json: stable definition ids for annotated mappings (from feat/codescan-spring-enrichment)."""
import json
import textwrap

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

FILES = {
    "build.gradle": 'dependencies { implementation "org.springframework.boot:spring-boot-starter-web" }\n',
    "src/main/java/demo/App.java": "package demo;\n@org.springframework.boot.autoconfigure.SpringBootApplication class App {}\n",
    "src/main/java/demo/Orders.java": """
        package demo;
        import org.springframework.web.bind.annotation.*;
        @RestController @RequestMapping("api/orders")
        class Orders {
            @GetMapping("{id}") String get(@PathVariable("id") String id, @RequestParam(required = false) String view) { return id; }
            @PostMapping(consumes = "application/json") String add() { return ""; }
        }
        """,
}


def scan(files=FILES, **kwargs):
    snapshot = SourceSnapshot("acme/demo", "https://github.com/acme/demo", "a" * 40, None,
                              {path: textwrap.dedent(text) for path, text in files.items()})
    return scan_snapshot(snapshot, "scan-1", **kwargs)["code_evidence.json"]


def test_definitions_have_stable_ids_and_slash_normalized_paths():
    evidence = scan()
    rows = {(row["method"], row["path_expression"]): row for row in evidence["payload"]["definitions"]}
    # "api/orders" + "{id}": Spring serves /api/orders/{id}; the join must not lose it (05aa363 returned null)
    assert set(rows) == {("GET", "/api/orders/{id}"), ("POST", "/api/orders")}
    get = rows[("GET", "/api/orders/{id}")]
    assert get["api_definition_id"].startswith("ad1:") and get["path_parts"] == ["api/orders", "{id}"]
    assert {(b["location"], b["name"], b["required"]) for b in get["request_bindings"]} == {
        ("path", "id", True), ("query", "view", False)}
    assert rows[("POST", "/api/orders")]["conditions"]["consumes"] == ["application/json"]
    assert scan()["payload"]["definitions"] == evidence["payload"]["definitions"]      # same source, same ids


def test_a_build_pinned_to_another_commit_is_skipped_not_fatal():
    evidence = scan(build={"commit": "b" * 40, "module": ".", "build_id": "ci-7"})
    assert evidence["payload"]["build"]["commit"] == "a" * 40 and evidence["payload"]["build"]["build_id"] is None
    assert "build_commit_mismatch" in evidence["payload"]["reasons"] and evidence["payload"]["status"] == "partial"
    assert evidence["payload"]["definitions"]


def test_unreadable_ci_input_is_a_reason():
    evidence = scan({**FILES, "sade-ci-input.json": json.dumps({"ci": {"manifest": "x"}})})
    assert "ci_input_invalid" in evidence["payload"]["reasons"]
    assert evidence["payload"]["definitions"]
