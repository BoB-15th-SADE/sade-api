"""PRIO-03: real source outputs and limits consumed by the priority mapper.

These tests do not implement an auth evaluator or the priority rules. In
particular, a declaration list is not proof that anonymous access is effective.
"""

from copy import deepcopy

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.analysis.sensitive.validation import validate as validate_sensitive_input
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts


JAVA = "app/src/main/java/x/Api.java"


def _scan(source, *, extra=None, issues=None):
    snapshot = SourceSnapshot(
        "example/priority", "https://github.com/example/priority", "a" * 40,
        None, {JAVA: "package x;\n" + source, **(extra or {})}, issues or [],
    )
    artifacts = scan_snapshot(snapshot, "prio-source-evidence")
    validate_artifacts(artifacts)
    validate_sensitive_input("inventory", artifacts["code_inventory.json"])
    return artifacts


@pytest.mark.parametrize("annotation,name,arguments", [
    ("@PermitAll", "PermitAll", []),
    ('@PreAuthorize("permitAll()")', "PreAuthorize", ["permitAll()"]),
    ('@PreAuthorize("isAuthenticated()")', "PreAuthorize", ["isAuthenticated()"]),
    ('@Secured("ROLE_OPERATOR")', "Secured", ["ROLE_OPERATOR"]),
    ('@RolesAllowed("OPERATOR")', "RolesAllowed", ["OPERATOR"]),
    ("@DenyAll", "DenyAll", []),
])
def test_explicit_access_declarations_retain_arguments_and_source(annotation, name, arguments):
    artifacts = _scan(f'''@RestController class Api {{
      {annotation}
      @DeleteMapping("/items") void remove() {{}}
    }}''')
    api = artifacts["code_inventory.json"]["apis"][0]
    assert (api["method"], api["path"]) == ("DELETE", "/items")
    assert api["code"]["access"] == [
        {"name": name, "arguments": arguments, "source": {"file": JAVA, "line": 3}}
    ]
    assert api["code"]["access_declarations"] == {
        "schema_version": "code-access-declarations-v1",
        "items": [{"name": name, "arguments": arguments,
                   "source": {"file": JAVA, "line": 3},
                   "scope": "handler_method", "declared_at": {"file": JAVA, "line": 3}}],
    }


@pytest.mark.parametrize("annotation", ["", "@CustomAccessPolicy", "@AnonymousAllowed"])
def test_empty_or_unsupported_access_does_not_emit_anonymous_permission(annotation):
    artifacts = _scan(f'''@RestController class Api {{
      {annotation} @GetMapping("/items") String items() {{return "ok";}}
    }}''')
    code = artifacts["code_inventory.json"]["apis"][0]["code"]
    assert code["access"] == []
    assert "anonymous_allowed" not in code


@pytest.mark.parametrize("access", [None, [], [
    {"name": "CustomAccessPolicy", "arguments": None,
     "source": {"file": JAVA, "line": 2}}
]])
def test_nullable_and_custom_legacy_access_remain_valid_without_permission_inference(access):
    artifacts = _scan('@RestController class Api { @GetMapping("/items") void items() {} }')
    artifacts = deepcopy(artifacts)
    code = artifacts["code_inventory.json"]["apis"][0]["code"]
    code["access"] = access
    del code["access_declarations"]  # old producer compatibility
    validate_artifacts(artifacts)
    validate_sensitive_input("inventory", artifacts["code_inventory.json"])
    assert code["access"] == access
    assert "anonymous_allowed" not in code


def test_class_protection_and_local_permission_both_survive_without_invented_override():
    artifacts = _scan('''@Secured("ROLE_OPERATOR")
      @RestController class Api {
        @PermitAll @DeleteMapping("/items") void remove() {}
      }''')
    access = artifacts["code_inventory.json"]["apis"][0]["code"]["access"]
    assert [(a["name"], a["source"]["line"]) for a in access] == [
        ("Secured", 2), ("PermitAll", 4)
    ]
    # The compact worker does not express policy family/precedence here. S3 must
    # not pick PermitAll merely because it occurs later in this list.
    assert all("scope" not in a for a in access)
    scoped = artifacts["code_inventory.json"]["apis"][0]["code"]["access_declarations"]["items"]
    assert [(a["name"], a["scope"]) for a in scoped] == [
        ("Secured", "handler_class"), ("PermitAll", "handler_method")
    ]


def test_filter_chain_policy_is_not_claimed_to_be_supported_by_compact_worker():
    controller = '''@RestController class Api {
      @PermitAll @DeleteMapping("/items") void remove() {}
    }'''
    plain = _scan(controller)
    protected = _scan(controller, extra={
        "app/src/main/java/x/SecurityConfig.java": '''package x;
          @Configuration class SecurityConfig {
            @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
              http.authorizeHttpRequests(a -> a.anyRequest().authenticated());
              return http.build();
            }
          }''',
    })
    # Identical compact access despite the additional filter chain is a known
    # coverage gap, not evidence that the filter chain permits anonymous access.
    assert (plain["code_inventory.json"]["apis"][0]["code"]["access"] ==
            protected["code_inventory.json"]["apis"][0]["code"]["access"])


def test_callee_protection_is_retained_but_is_not_a_local_handler_override():
    artifacts = _scan('''@RestController class Api {
      private ItemService service;
      @PermitAll @GetMapping("/items") void items() { service.check(); }
    }
    class ItemService {
      @PreAuthorize("isAuthenticated()") void check() {}
    }''')
    access = artifacts["code_inventory.json"]["apis"][0]["code"]["access"]
    assert [a["name"] for a in access] == ["PermitAll", "PreAuthorize"]
    assert access[1]["source"]["line"] > access[0]["source"]["line"]
    scoped = artifacts["code_inventory.json"]["apis"][0]["code"]["access_declarations"]["items"]
    assert [(a["name"], a["scope"]) for a in scoped] == [
        ("PermitAll", "handler_method"), ("PreAuthorize", "callee_method")
    ]


def test_route_interface_access_is_distinct_from_implementation_handler_access():
    artifacts = _scan('''interface Routes {
      @PermitAll @DeleteMapping("/items") void remove();
    }
    @RestController @Secured("ROLE_OPERATOR") class Api implements Routes {
      public void remove() {}
    }''')
    code = artifacts["code_inventory.json"]["apis"][0]["code"]
    assert [a["name"] for a in code["access"]] == ["Secured", "PermitAll"]
    assert [(a["name"], a["scope"]) for a in code["access_declarations"]["items"]] == [
        ("Secured", "handler_class"), ("PermitAll", "route_method")
    ]


def test_composed_access_keeps_meta_definition_and_actual_usage_separate():
    meta_file = "app/src/main/java/x/OperatorOnly.java"
    artifacts = _scan('''@RestController class Api {
      @OperatorOnly @GetMapping("/items") void items() {}
    }''', extra={meta_file: '''package x;
      @PreAuthorize("hasRole('OPERATOR')")
      @interface OperatorOnly {}
    '''})
    code = artifacts["code_inventory.json"]["apis"][0]["code"]
    declaration, = code["access_declarations"]["items"]
    assert code["access"] == [{"name": "PreAuthorize", "arguments": ["hasRole('OPERATOR')"],
                              "source": {"file": meta_file, "line": 2}}]
    assert declaration["scope"] == "handler_method"
    assert declaration["source"] == {"file": meta_file, "line": 2}
    assert declaration["declared_at"] == {"file": JAVA, "line": 3}


@pytest.mark.parametrize("class_expression,local_expression", [
    ("isAuthenticated()", "permitAll()"), ("permitAll()", "isAuthenticated()"),
])
def test_same_family_override_inputs_preserve_scope_without_computing_auth(
        class_expression, local_expression):
    artifacts = _scan(f'''@PreAuthorize("{class_expression}")
      @RestController class Api {{
        @PreAuthorize("{local_expression}") @DeleteMapping("/items") void remove() {{}}
      }}''')
    code = artifacts["code_inventory.json"]["apis"][0]["code"]
    declarations = code["access_declarations"]["items"]
    assert [(d["scope"], d["arguments"]) for d in declarations] == [
        ("handler_class", [class_expression]), ("handler_method", [local_expression])
    ]
    assert code["access"] == [
        {k: d[k] for k in ("name", "arguments", "source")} for d in declarations
    ]
    assert "anonymous_allowed" not in code


@pytest.mark.parametrize("key,value", [
    ("schema_version", "future-unsupported"), ("items", None),
    ("scope", "global_effective"), ("scope", None),
    ("declared_at", {"file": JAVA, "line": 0}),
    ("declared_at", {"file": "../Api.java", "line": 1}),
])
def test_invalid_optional_access_provenance_is_rejected(key, value):
    artifacts = _scan('''@RestController class Api {
      @PermitAll @GetMapping("/items") void items() {}
    }''')
    declarations = artifacts["code_inventory.json"]["apis"][0]["code"]["access_declarations"]
    if key in {"schema_version", "items"}:
        declarations[key] = value
    else:
        declarations["items"][0][key] = value
    with pytest.raises(ValueError, match="access_declarations"):
        validate_artifacts(artifacts)
    with pytest.raises(ValueError, match="access_declarations"):
        validate_sensitive_input("inventory", artifacts["code_inventory.json"])


@pytest.mark.parametrize("location", ["source", "declared_at"])
def test_optional_access_rejects_null_source_file_in_both_validators(location):
    artifacts = _scan('''@RestController class Api {
      @PermitAll @GetMapping("/items") void items() {}
    }''')
    declaration = artifacts["code_inventory.json"]["apis"][0]["code"]["access_declarations"]["items"][0]
    declaration[location]["file"] = None
    with pytest.raises(ValueError, match="access_declarations"):
        validate_artifacts(artifacts)
    with pytest.raises(ValueError, match="access_declarations"):
        validate_sensitive_input("inventory", artifacts["code_inventory.json"])


def test_optional_access_requires_explicit_nullable_arguments_in_both_validators():
    artifacts = _scan('''@RestController class Api {
      @PermitAll @GetMapping("/items") void items() {}
    }''')
    declaration = artifacts["code_inventory.json"]["apis"][0]["code"]["access_declarations"]["items"][0]
    del declaration["arguments"]
    with pytest.raises(ValueError, match="access_declarations"):
        validate_artifacts(artifacts)
    with pytest.raises(ValueError, match="access_declarations"):
        validate_sensitive_input("inventory", artifacts["code_inventory.json"])


@pytest.mark.parametrize("path,value", [
    ("name", ""), ("arguments", [""]), ("source.file", ""),
    ("declared_at.file", "/Api.java"), ("source.file", "C:/Api.java"),
    ("declared_at.file", r"src\Api.java"), ("source.line", True),
    ("declared_at.extra", "unexpected"),
])
def test_optional_access_type_and_path_boundaries_match_both_validators(path, value):
    artifacts = _scan('''@RestController class Api {
      @PermitAll @GetMapping("/items") void items() {}
    }''')
    target = artifacts["code_inventory.json"]["apis"][0]["code"]["access_declarations"]["items"][0]
    keys = path.split(".")
    for key in keys[:-1]:
        target = target[key]
    target[keys[-1]] = value
    with pytest.raises(ValueError, match="access_declarations"):
        validate_artifacts(artifacts)
    with pytest.raises(ValueError, match="access_declarations"):
        validate_sensitive_input("inventory", artifacts["code_inventory.json"])


@pytest.mark.parametrize("arguments", [None, [], ["OPERATOR"]])
def test_optional_access_explicit_null_arguments_and_lines_are_valid(arguments):
    artifacts = _scan('''@RestController class Api {
      @PermitAll @GetMapping("/items") void items() {}
    }''')
    declaration = artifacts["code_inventory.json"]["apis"][0]["code"]["access_declarations"]["items"][0]
    declaration["arguments"] = arguments
    declaration["source"]["line"] = None
    declaration["declared_at"]["line"] = None
    validate_artifacts(artifacts)
    validate_sensitive_input("inventory", artifacts["code_inventory.json"])


def test_unresolved_security_expression_is_not_a_literal_permission():
    artifacts = _scan('''@RestController class Api {
      @PreAuthorize(POLICY) @GetMapping("/items") void items() {}
    }''')
    access = artifacts["code_inventory.json"]["apis"][0]["code"]["access"]
    assert access[0]["name"] == "PreAuthorize"
    assert access[0]["arguments"] == []
    # [] cannot distinguish a missing argument from a nonliteral expression.
    # Neither qualifies as a supported permitAll()/authentication expression.


def test_parse_and_source_failures_are_visible_alongside_empty_access():
    artifacts = _scan('''@RestController class Api {
      @GetMapping("/items") void items() {}
    }''', extra={"app/src/main/java/x/Broken.java": "class Broken { void f( {"},
        issues=[{"code": "SOURCE_UNAVAILABLE", "at": "/apis", "detail": "Source incomplete"}])
    inventory = artifacts["code_inventory.json"]
    assert inventory["scan"]["status"] == "partial"
    assert {"JAVA_PARSE", "SOURCE_UNAVAILABLE"} <= {x["code"] for x in inventory["scan"]["issues"]}
    assert inventory["apis"][0]["code"]["access"] == []


@pytest.mark.parametrize("annotation,method", [
    ("PutMapping", "PUT"), ("PatchMapping", "PATCH"), ("DeleteMapping", "DELETE"),
])
def test_change_method_is_a_source_declaration_even_without_database_execution(annotation, method):
    artifacts = _scan(f'''@RestController class Api {{
      @PermitAll @{annotation}("/items") void change() {{}}
    }}''')
    assert artifacts["code_inventory.json"]["apis"][0]["method"] == method
    assert not [e for e in artifacts["code_flow.json"]["edges"] if e["kind"] == "database_access"]


def test_database_operations_are_bound_to_their_actual_entry_api():
    artifacts = _scan('''@RestController class Api {
      private ItemRepository repository;
      @PostMapping("/search") void search() { repository.findAll(); }
      @PostMapping("/save") void save() { repository.save(null); }
      @GetMapping("/write") void write() { repository.deleteAll(); }
      @GetMapping("/unknown") void unknown() { repository.customAction(); }
    }
    interface ItemRepository extends JpaRepository<Item, Long> {}
    @Entity class Item {}''')
    flow = artifacts["code_flow.json"]
    rows = [e for e in flow["edges"] if e["kind"] == "database_access"]
    assert {(e["entry_api"]["method"], e["entry_api"]["path"], e["database"]["operation"])
            for e in rows} == {
        ("POST", "/search", "read"), ("POST", "/save", "write"),
        ("GET", "/write", "write"), ("GET", "/unknown", None),
    }
    for edge in rows:
        assert flow["nodes"][edge["from"]]["kind"] == "service"
        assert edge["resolution"] == "unresolved"  # no configured DB destination
        assert edge["evidence"][0]["file"] == JAVA
        assert edge["evidence"][0]["line"] >= 1
        assert edge["via"]


def test_jdbc_unknown_sql_and_unbound_write_do_not_invent_api_write_evidence():
    artifacts = _scan('''import org.springframework.jdbc.core.JdbcTemplate;
    @RestController class Api {
      private JdbcTemplate jdbc;
      @PostMapping("/search") void search() { jdbc.queryForList("SELECT id FROM items"); }
      @PostMapping("/unknown") void unknown(String sql) { jdbc.execute(sql); }
      void notAnApi() { jdbc.update("DELETE FROM items"); }
    }''')
    rows = [e for e in artifacts["code_flow.json"]["edges"] if e["kind"] == "database_access"]
    bound = {e["entry_api"]["path"]: e for e in rows if "entry_api" in e}
    assert bound["/search"]["database"]["operation"] == "read"
    assert bound["/unknown"]["database"]["operation"] is None
    unbound = [e for e in rows if "entry_api" not in e]
    assert len(unbound) == 1
    assert unbound[0]["database"]["operation"] == "write"


def test_generated_openapi_is_explicitly_the_same_code_source():
    artifacts = _scan('''@RestController class Api {
      @PermitAll @DeleteMapping("/items") void remove() {}
    }''')
    inventory = artifacts["code_inventory.json"]
    spec = next(v for name, v in artifacts.items() if name.startswith("OpenAPI/"))
    assert spec["x-sade"]["source_type"] == "code"
    assert spec["x-sade"]["repo"] == inventory["repo"]
    assert spec["x-sade"]["scan"]["id"] == inventory["scan"]["id"]
    assert "security" not in spec["paths"]["/items"]["delete"]
    # Missing security in generated output cannot supply independent anonymous
    # customer-Spec evidence or a code-versus-customer-Spec conflict.


def test_optional_access_metadata_preserves_sensitive_decisions_and_legacy_input():
    from sade_code_worker.analysis.sensitive.pipeline import analyze

    artifacts = _scan('''@RestController class Api {
      @PermitAll @GetMapping("/contacts") Contact contacts() { return null; }
    }
    record Contact(String email) {}''')
    bundle = {
        "inventory": artifacts["code_inventory.json"], "flow": artifacts["code_flow.json"],
        "openapi": {key.removeprefix("OpenAPI/").removesuffix(".json"): value
                    for key, value in artifacts.items() if key.startswith("OpenAPI/")},
    }
    legacy = deepcopy(bundle)
    for api in legacy["inventory"]["apis"]:
        del api["code"]["access_declarations"]
    current_report, current_rules = analyze(bundle, {}, "2026-11-15T00:00:00Z")
    legacy_report, legacy_rules = analyze(legacy, {}, "2026-11-15T00:00:00Z")
    assert current_rules == legacy_rules
    assert current_report["fields"]  # exercise actual classification, not an empty report
    assert current_report.pop("input_sha256") != legacy_report.pop("input_sha256")
    assert current_report == legacy_report
