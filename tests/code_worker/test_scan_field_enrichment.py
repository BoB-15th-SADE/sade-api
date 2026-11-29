"""Source-backed Spring request field and datasource regressions."""

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def _scan(files):
    return scan_snapshot(SourceSnapshot("example/repo", "https://github.com/example/repo",
                                        "a" * 40, None, files), "field-enrichment")


def _db_files(config, compose=None):
    files = {
        "app/src/main/resources/application.yaml": config,
        "app/src/main/java/x/C.java": '''package x;
            @RestController class C { private ItemRepository repository;
              @GetMapping("/items") String items() { repository.findAll(); return "ok"; }
            }''',
        "app/src/main/java/x/ItemRepository.java": '''package x;
            interface ItemRepository extends JpaRepository<Item, Long> {}''',
        "app/src/main/java/x/Item.java": 'package x; @Entity class Item {}',
    }
    if compose:
        files["compose.yaml"] = compose
    return files


def test_request_param_file_is_multipart_body_not_query_parameter():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController class C {
          @PostMapping("/upload") String upload(@RequestParam("file") MultipartFile file) { return "ok"; }
        }'''})
    api = result["code_inventory.json"]["apis"][0]
    assert api["fields"]["request"]["parameters"] == []
    assert api["fields"]["request"]["body"]["content"] == [{
        "media_type": "multipart/form-data", "schema": {"type": "object", "properties": {
            "file": {"type": "string", "format": "binary"}}}}]
    operation = result["OpenAPI/app.json"]["paths"]["/upload"]["post"]
    assert "multipart/form-data" in operation["requestBody"]["content"]


def test_optional_and_required_multipart_parts_keep_required_body():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController class C {
          @PostMapping("/upload") String upload(@RequestParam("file") MultipartFile file,
              @RequestParam(value="preview", required=false) MultipartFile preview) { return "ok"; }
        }'''})
    operation = result["OpenAPI/app.json"]["paths"]["/upload"]["post"]
    assert operation["requestBody"]["required"] is True
    assert set(operation["requestBody"]["content"]["multipart/form-data"]["schema"]["properties"]) == {
        "file", "preview"}


def test_pageable_expands_to_spring_query_parameters():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        import org.springframework.data.domain.Pageable;
        @RestController class C {
          @GetMapping("/items") String items(Pageable pageable) { return "ok"; }
        }'''})
    api = result["code_inventory.json"]["apis"][0]
    assert [(p["in"], p["name"]) for p in api["fields"]["request"]["parameters"]] == [
        ("query", "page"), ("query", "size"), ("query", "sort")]
    assert [p["required"] for p in result["OpenAPI/app.json"]["paths"]["/items"]["get"]["parameters"]] == [
        False, False, False]


def test_qualified_pageable_uses_prefixed_query_names():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        import org.springframework.data.domain.Pageable;
        @RestController class C {
          @GetMapping("/items") String items(@Qualifier("items") Pageable pageable) { return "ok"; }
        }'''})
    params = result["code_inventory.json"]["apis"][0]["fields"]["request"]["parameters"]
    assert [p["name"] for p in params] == ["items_page", "items_size", "items_sort"]


def test_mapping_path_variable_without_handler_argument_is_in_inventory():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController class C {
          @DeleteMapping("/articles/{slug}/comments/{id}")
          void delete(@PathVariable("id") int id) { }
        }'''})
    params = result["code_inventory.json"]["apis"][0]["fields"]["request"]["parameters"]
    assert {(p["in"], p["name"]) for p in params} == {("path", "slug"), ("path", "id")}


def test_unannotated_project_object_is_model_attribute_query_parameter():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController class C {
          @GetMapping("/items") String items(ItemQuery query) { return "ok"; }
        }
        class ItemQuery { String name; Integer page; }'''})
    api = result["code_inventory.json"]["apis"][0]
    assert [(p["in"], p["name"]) for p in api["fields"]["request"]["parameters"]] == [
        ("query", "query")]
    assert "query" in [p["name"] for p in result["OpenAPI/app.json"]["paths"]["/items"]["get"]["parameters"]]


def test_unannotated_simple_types_are_optional_query_parameters():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController class C {
          @GetMapping("/items") String items(Integer page, String filter) { return "ok"; }
        }'''})
    params = result["code_inventory.json"]["apis"][0]["fields"]["request"]["parameters"]
    assert [(p["name"], p["schema"]["type"]) for p in params] == [
        ("page", "integer"), ("filter", "string")]
    operation = result["OpenAPI/app.json"]["paths"]["/items"]["get"]
    assert [p["required"] for p in operation["parameters"]] == [False, False]


def test_unannotated_spring_authentication_subclass_is_not_query_parameter():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController class C {
          @GetMapping("/me") String me(AuthToken token) { return "ok"; }
        }''',
        "app/src/main/java/x/AuthToken.java": '''package x;
        import org.springframework.security.oauth2.server.resource.authentication.AbstractOAuth2TokenAuthenticationToken;
        class AuthToken extends AbstractOAuth2TokenAuthenticationToken<Jwt> {}'''})
    api = result["code_inventory.json"]["apis"][0]
    assert api["fields"]["request"]["parameters"] == []


def test_dynamic_datasource_with_explicit_profile_resolves_unique_database():
    files = _db_files('''spring:
  datasource:
    dynamic:
      datasource:
        primaryDb:
          url: ${DB_URL:jdbc:postgresql://db:5432/shop}
''', '''services:
  app:
    build: ./app
    environment:
      SPRING_PROFILES_ACTIVE: dev
''')
    files["app/src/main/resources/application-dev.yaml"] = '''spring:
  datasource:
    dynamic:
      datasource:
        primaryDb:
          url: ${DB_URL:jdbc:postgresql://db:5432/shop}
'''
    del files["app/src/main/resources/application.yaml"]
    flow = _scan(files)["code_flow.json"]
    edge = next(e for e in flow["edges"] if e["kind"] == "database_access")
    assert edge["resolution"] == "resolved"
    assert flow["nodes"][edge["to"]]["name"] == "shop"


def test_dynamic_datasource_without_selected_profile_stays_unresolved():
    files = _db_files("spring.application.name: shop\n")
    files["app/src/main/resources/application-dev.yaml"] = '''spring:
  datasource:
    dynamic:
      datasource:
        primaryDb:
          url: jdbc:postgresql://db:5432/shop
'''
    flow = _scan(files)["code_flow.json"]
    edge = next(e for e in flow["edges"] if e["kind"] == "database_access")
    assert edge["resolution"] == "unresolved" and edge["to"] is None


def test_dynamic_datasource_multiple_targets_do_not_choose_master_by_name():
    files = _db_files('''spring:
  datasource:
    dynamic:
      datasource:
        master:
          url: jdbc:postgresql://master:5432/shop
        replica:
          url: jdbc:postgresql://replica:5432/shop
''')
    flow = _scan(files)["code_flow.json"]
    edges = [edge for edge in flow["edges"] if edge["kind"] == "database_access"]
    assert {edge["resolution"] for edge in edges} == {"candidate"}
    assert {flow["nodes"][edge["to"]]["host"] for edge in edges} == {"master", "replica"}


def test_active_profile_overrides_default_dynamic_primary():
    files = _db_files('''spring:
  datasource:
    dynamic:
      primary: master
      datasource:
        master:
          url: jdbc:postgresql://master:5432/shop
        replica:
          url: jdbc:postgresql://replica:5432/shop
''', '''services:
  app:
    build: ./app
    environment:
      SPRING_PROFILES_ACTIVE: dev
''')
    files["app/src/main/resources/application-dev.yaml"] = '''spring:
  datasource:
    dynamic:
      primary: replica
'''
    flow = _scan(files)["code_flow.json"]
    edge = next(e for e in flow["edges"] if e["kind"] == "database_access")
    assert edge["resolution"] == "resolved"
    assert flow["nodes"][edge["to"]]["host"] == "replica"


def test_response_entity_local_variable_keeps_declared_status_and_header():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController class C {
          @PostMapping("/items") ResponseEntity<String> create() {
            ResponseEntity<String> response = ResponseEntity.status(HttpStatus.CREATED)
                .header("Location", "/items/1").body("created");
            return response;
          }
        }'''})
    response = result["code_inventory.json"]["apis"][0]["fields"]["responses"][0]
    assert response["status_code"] == "201"
    assert response["headers"] == [{"name": "location", "schema": {"type": "string"}}]


def test_dynamic_response_header_stays_unknown():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController class C {
          @GetMapping("/items") ResponseEntity<String> items(String headerName) {
            return ResponseEntity.ok().header(headerName, "value").body("ok");
          }
        }'''})
    response = result["code_inventory.json"]["apis"][0]["fields"]["responses"][0]
    assert response["headers"] is None


def test_response_entity_content_type_constant_reaches_openapi():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        import org.springframework.http.MediaType;
        @RestController class C {
          @GetMapping("/items") ResponseEntity<Item> items() {
            return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(new Item());
          }
        }
        class Item { String name; }'''})
    response = result["code_inventory.json"]["apis"][0]["fields"]["responses"][0]
    assert response["body"]["content"][0]["media_type"] == "application/json"
    operation = result["OpenAPI/app.json"]["paths"]["/items"]["get"]
    assert "application/json" in operation["responses"]["200"]["content"]


def test_payload_method_named_content_type_does_not_set_response_media():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        import org.springframework.http.MediaType;
        @RestController class C {
          @GetMapping("/items") ResponseEntity<Item> items() {
            return ResponseEntity.ok().body(new Item().contentType(MediaType.APPLICATION_JSON));
          }
        }
        class Item { Item contentType(MediaType media) { return this; } }'''})
    response = result["code_inventory.json"]["apis"][0]["fields"]["responses"][0]
    assert response["body"]["content"][0]["media_type"] is None
