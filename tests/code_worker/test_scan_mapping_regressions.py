"""Regression cases for Java mapping identity and client call extraction."""

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def _scan(files):
    return scan_snapshot(SourceSnapshot("example/repo", "https://github.com/example/repo",
                                        "a" * 40, None, files), "scan-1")


def test_root_source_and_config_share_one_application_module():
    result = _scan({
        "src/main/resources/application.properties": "spring.application.name=shop\n",
        "src/main/java/x/FirstController.java": '''package x;
            @RestController class FirstController {
              @GetMapping("/first") String first() { return "ok"; }
            }''',
        "src/main/java/x/SecondController.java": '''package x;
            @RestController class SecondController {
              @GetMapping("/second") String second() { return "ok"; }
            }''',
    })
    assert {api["service"]["name"] for api in result["code_inventory.json"]["apis"]} == {"shop"}
    assert {name for name in result if name.startswith("OpenAPI/")} == {"OpenAPI/shop.json"}


def test_declared_spring_media_type_constants_reach_inventory_and_openapi():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        import org.springframework.http.MediaType;
        @RestController class C {
          @PostMapping(path="/items", consumes=MediaType.APPLICATION_JSON_VALUE,
                       produces=MediaType.APPLICATION_JSON_VALUE)
          String create(@RequestBody String body) { return body; }
        }'''})
    api = result["code_inventory.json"]["apis"][0]
    assert api["fields"]["request"]["body"]["content"][0]["media_type"] == "application/json"
    assert api["fields"]["responses"][0]["body"]["content"][0]["media_type"] == "application/json"
    operation = result["OpenAPI/app.json"]["paths"]["/items"]["post"]
    assert "application/json" in operation["requestBody"]["content"]
    assert "application/json" in operation["responses"]["200"]["content"]


def test_unannotated_multipart_file_with_declared_consumes_is_request_body():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        import org.springframework.http.MediaType;
        @RestController class C {
          @PostMapping(path="/images", consumes=MediaType.MULTIPART_FORM_DATA_VALUE)
          String upload(MultipartFile image) { return "ok"; }
        }'''})
    api = result["code_inventory.json"]["apis"][0]
    assert api["fields"]["request"]["body"] == {"content": [{
        "media_type": "multipart/form-data", "schema": {"type": "object", "properties": {
            "image": {"type": "string", "format": "binary"}}}}]}
    assert "multipart/form-data" in result["OpenAPI/app.json"]["paths"]["/images"]["post"]["requestBody"]["content"]


def test_response_entity_static_branches_keep_distinct_statuses_and_absent_body():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController class C {
          @GetMapping("/item") ResponseEntity<String> item(boolean missing) {
            if (missing) return ResponseEntity.notFound().build();
            return ResponseEntity.ok("found");
          }
        }'''})
    responses = result["code_inventory.json"]["apis"][0]["fields"]["responses"]
    assert {response["status_code"] for response in responses} == {"200", "404"}
    assert next(r for r in responses if r["status_code"] == "404")["body"] == {"state": "absent"}
    assert all(response["headers"] == [] for response in responses)


def test_response_entity_status_choice_keeps_both_declared_statuses():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController class C {
          @PostMapping("/item") ResponseEntity<String> item(boolean created) {
            return ResponseEntity.status(created ? HttpStatus.CREATED : HttpStatus.OK).body("item");
          }
        }'''})
    responses = result["code_inventory.json"]["apis"][0]["fields"]["responses"]
    assert {response["status_code"] for response in responses} == {"200", "201"}


def test_response_entity_unknown_branch_does_not_turn_into_only_ok():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController class C {
          @GetMapping("/item") ResponseEntity<String> item(boolean cached) {
            if (cached) return ResponseEntity.ok("cached");
            return unknownResponse();
          }
          ResponseEntity<String> unknownResponse() { return null; }
        }'''})
    responses = result["code_inventory.json"]["apis"][0]["fields"]["responses"]
    assert {response["status_code"] for response in responses} == {"200", None}


def test_response_status_uses_method_and_controller_class_declarations():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController @ResponseStatus(HttpStatus.CREATED) class C {
          @GetMapping("/created") String created() { return "ok"; }
          @GetMapping("/bad") @ResponseStatus(HttpStatus.BAD_REQUEST)
          String bad() { return "bad"; }
        }'''})
    by_path = {api["path"]: api for api in result["code_inventory.json"]["apis"]}
    assert by_path["/created"]["fields"]["responses"][0]["status_code"] == "201"
    assert by_path["/bad"]["fields"]["responses"][0]["status_code"] == "400"


def test_response_status_supports_static_import_and_code_attribute():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        import static org.springframework.http.HttpStatus.BAD_REQUEST;
        @RestController class C {
          @GetMapping("/bad") @ResponseStatus(code = BAD_REQUEST)
          String bad() { return "bad"; }
        }'''})
    response = result["code_inventory.json"]["apis"][0]["fields"]["responses"][0]
    assert response["status_code"] == "400"


def test_response_entity_numeric_and_dynamic_statuses():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController class C {
          @GetMapping("/literal") ResponseEntity<String> literal() {
            return ResponseEntity.status(422).body("invalid");
          }
          @GetMapping("/code") ResponseEntity<String> code() {
            return ResponseEntity.status(HttpStatusCode.valueOf(429)).body("slow");
          }
          @GetMapping("/dynamic") ResponseEntity<String> dynamic(int status) {
            return ResponseEntity.status(status).body("unknown");
          }
        }'''})
    inv = result["code_inventory.json"]
    by_path = {api["path"]: api for api in inv["apis"]}
    assert by_path["/literal"]["fields"]["responses"][0]["status_code"] == "422"
    assert by_path["/code"]["fields"]["responses"][0]["status_code"] == "429"
    assert by_path["/dynamic"]["fields"]["responses"][0]["status_code"] is None
    assert any(issue["code"] == "RESPONSE_STATUS_UNRESOLVED" for issue in inv["scan"]["issues"])


def test_optional_response_entity_reads_success_and_problem_detail_advice():
    result = _scan({
        "app/pom.xml": """<project><dependencies><dependency><groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-webmvc</artifactId></dependency></dependencies></project>""",
        "app/src/main/java/x/App.java": "package x; @SpringBootApplication class App {}",
        "app/src/main/java/x/C.java": '''package x;
            import org.springframework.http.HttpStatus;
            import org.springframework.http.ProblemDetail;
            import org.springframework.http.ResponseEntity;
            record Item(String code) {}
            @RestController class C {
              private Items items;
              @GetMapping("/items/{code}") ResponseEntity<Item> item(@PathVariable String code) {
                return items.find(code).map(ResponseEntity::ok).orElseThrow(() -> MissingItem.forCode(code));
              }
              @GetMapping("/lookup/{code}") ResponseEntity<Item> lookup(@PathVariable String code) {
                return ResponseEntity.of(items.find(code));
              }
            }
            class MissingItem extends RuntimeException {
              static MissingItem forCode(String code) { return new MissingItem(); }
            }
            @RestControllerAdvice class Advice {
              @ExceptionHandler(MissingItem.class) ProblemDetail missing(MissingItem error) {
                ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.NOT_FOUND, "missing");
                problem.setTitle("Not found");
                return problem;
              }
            }
        ''',
        "app/src/main/java/x/Items.java": '''package x;
            import java.util.Optional;
            class Items { Optional<Item> find(String code) { return Optional.empty(); } }''',
    })
    apis = {api["path"]: api for api in result["code_inventory.json"]["apis"]}
    api = apis["/items/{code}"]
    responses = {response["status_code"]: response for response in api["fields"]["responses"]}
    assert set(responses) == {"200", "404"}
    assert responses["200"]["headers"] == []
    assert responses["200"]["body"]["content"][0]["schema"] == {"$ref": "#/$defs/Item"}
    assert responses["404"]["body"]["content"][0]["schema"]["properties"]["status"]["type"] == "integer"
    assert responses["404"]["body"]["content"][0]["media_type"] == "application/problem+json"
    operation = result["OpenAPI/app.json"]["paths"]["/items/{code}"]["get"]
    assert "application/problem+json" in operation["responses"]["404"]["content"]
    lookup = {response["status_code"]: response for response in apis["/lookup/{code}"]["fields"]["responses"]}
    assert set(lookup) == {"200", "404"}
    assert lookup["404"]["body"] == {"state": "absent"}


def test_widened_response_entity_infers_body_type_and_named_headers():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        import org.springframework.http.MediaType;
        import org.springframework.http.ResponseEntity;
        import org.springframework.http.ProblemDetail;
        record Created(String id) {}
        @RestController class C {
          @PostMapping(path="/items", produces="application/json") ResponseEntity<Object> create(java.net.URI link) {
            var dto = new Created("42");
            return ResponseEntity.created(link).header("X-Trace", "v").body(dto);
          }
          @GetMapping("/problem") ResponseEntity<Object> problem() {
            ProblemDetail problem = ProblemDetail.forStatus(422);
            return ResponseEntity.status(422).contentType(MediaType.APPLICATION_PROBLEM_JSON).body(problem);
          }
          @GetMapping("/ambient") ResponseEntity<?> ambient(String name) {
            return ResponseEntity.ok().header(name, "dynamic").body(null);
          }
          @GetMapping("/dynamic-status") ProblemDetail dynamic(boolean flag) {
            var problem = ProblemDetail.forStatus(404);
            if (flag) problem.setStatus(422);
            return problem;
          }
        }'''})
    by_path = {api["path"]: api["fields"]["responses"][0] for api in result["code_inventory.json"]["apis"]}
    assert by_path["/items"]["status_code"] == "201"
    assert {header["name"] for header in by_path["/items"]["headers"]} == {"location", "x-trace"}
    assert by_path["/items"]["body"]["content"][0]["schema"] == {"$ref": "#/$defs/Created"}
    assert by_path["/problem"]["status_code"] == "422"
    assert by_path["/problem"]["body"]["content"][0]["schema"]["properties"]["detail"]["type"] == "string"
    assert by_path["/ambient"]["headers"] is None
    assert by_path["/ambient"]["body"] == {"state": "absent"}
    assert by_path["/dynamic-status"]["status_code"] is None


def test_response_status_exception_preserves_explicit_and_unknown_status():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController class C {
          @GetMapping("/bad") String bad() {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
          }
          @GetMapping("/dynamic") String dynamic(HttpStatus status) {
            throw new ResponseStatusException(status);
          }
          @GetMapping("/branches") String branches(boolean flag) {
            if (flag) throw new ResponseStatusException(HttpStatus.BAD_REQUEST); throw new ResponseStatusException(HttpStatus.NOT_FOUND);
          }
        }'''})
    inventory = result["code_inventory.json"]
    by_path = {api["path"]: api for api in inventory["apis"]}
    assert {r["status_code"] for r in by_path["/bad"]["fields"]["responses"]} == {"400"}
    assert {r["status_code"] for r in by_path["/dynamic"]["fields"]["responses"]} == {None}
    assert {r["status_code"] for r in by_path["/branches"]["fields"]["responses"]} == {"400", "404"}
    assert any(issue["code"] == "RESPONSE_STATUS_UNRESOLVED" for issue in inventory["scan"]["issues"])


def test_same_status_body_variant_is_not_erased_from_openapi():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController class C {
          @GetMapping(path="/item", produces="application/json")
          ResponseEntity<String> item(boolean empty) {
            if (!empty) return ResponseEntity.ok("found");
            return ResponseEntity.ok().build();
          }
        }'''})
    responses = result["code_inventory.json"]["apis"][0]["fields"]["responses"]
    assert len(responses) == 2
    operation = result["OpenAPI/app.json"]["paths"]["/item"]["get"]
    assert "application/json" in operation["responses"]["200"]["content"]
    assert any(issue["code"] == "OPENAPI_RESPONSE_VARIANT_UNRESOLVED"
               for issue in result["OpenAPI/app.json"]["x-sade"]["scan"]["issues"])


def test_reachable_service_exception_uses_global_advice_response():
    result = _scan({"app/src/main/java/x/Shop.java": '''package x;
        @RestController class Shop {
          private ItemService service;
          @GetMapping("/item") String item() { return service.find(); }
        }
        class ItemService { String find() { throw new MissingItem(); } }
        class MissingItem extends RuntimeException { }
        @RestControllerAdvice class Errors {
          @ExceptionHandler(MissingItem.class) @ResponseStatus(HttpStatus.NOT_FOUND)
          String missing(MissingItem error) { return "missing"; }
        }'''})
    responses = result["code_inventory.json"]["apis"][0]["fields"]["responses"]
    assert {item["status_code"] for item in responses} == {"200", "404"}
    assert {"200", "404"} <= set(result["OpenAPI/app.json"]["paths"]["/item"]["get"]["responses"])


def test_controller_local_exception_handler_precedes_global_advice():
    result = _scan({"app/src/main/java/x/Shop.java": '''package x;
        @RestController class Shop {
          @GetMapping("/item") String item() { throw new MissingItem(); }
          @ExceptionHandler(MissingItem.class) @ResponseStatus(HttpStatus.CONFLICT)
          String local(MissingItem error) { return "local"; }
        }
        class MissingItem extends RuntimeException { }
        @RestControllerAdvice class Errors {
          @ExceptionHandler(MissingItem.class) @ResponseStatus(HttpStatus.NOT_FOUND)
          String global(MissingItem error) { return "global"; }
        }'''})
    responses = result["code_inventory.json"]["apis"][0]["fields"]["responses"]
    assert {item["status_code"] for item in responses} == {"200", "409"}


def test_local_handler_wins_even_if_global_advice_selector_is_unresolved():
    result = _scan({"app/src/main/java/x/Shop.java": '''package x;
        @RestController class Shop {
          @GetMapping("/item") String item() { throw new MissingItem(); }
          @ExceptionHandler(MissingItem.class) @ResponseStatus(HttpStatus.CONFLICT)
          String local(MissingItem error) { return "local"; }
        }
        class MissingItem extends RuntimeException { }
        @RestControllerAdvice(annotations = SomeMarker.class) class Errors {
          @ExceptionHandler(MissingItem.class) @ResponseStatus(HttpStatus.NOT_FOUND)
          String global(MissingItem error) { return "global"; }
        }'''})
    responses = result["code_inventory.json"]["apis"][0]["fields"]["responses"]
    assert {item["status_code"] for item in responses} == {"200", "409"}


def test_caught_exception_does_not_reach_controller_response():
    result = _scan({"app/src/main/java/x/Shop.java": '''package x;
        @RestController class Shop {
          private ItemService service;
          @GetMapping("/item") String item() { return service.find(); }
        }
        class ItemService {
          String find() {
            try { throw new MissingItem(); }
            catch (MissingItem error) { return "fallback"; }
          }
        }
        class MissingItem extends RuntimeException { }
        @RestControllerAdvice class Errors {
          @ExceptionHandler(MissingItem.class) @ResponseStatus(HttpStatus.NOT_FOUND)
          String missing(MissingItem error) { return "missing"; }
        }'''})
    responses = result["code_inventory.json"]["apis"][0]["fields"]["responses"]
    assert {item["status_code"] for item in responses} == {"200"}


def test_exception_class_response_status_applies_without_handler():
    result = _scan({"app/src/main/java/x/Shop.java": '''package x;
        @RestController class Shop {
          @GetMapping("/item") String item() { throw new MissingItem(); }
        }
        @ResponseStatus(HttpStatus.NOT_FOUND)
        class MissingItem extends RuntimeException { }'''})
    responses = result["code_inventory.json"]["apis"][0]["fields"]["responses"]
    assert {item["status_code"] for item in responses} == {"200", "404"}


def test_void_handler_exception_adds_response_without_crashing():
    result = _scan({"app/src/main/java/x/Shop.java": '''package x;
        @RestController class Shop {
          @PostMapping("/item") void item() { throw new MissingItem(); }
        }
        @ResponseStatus(HttpStatus.NOT_FOUND)
        class MissingItem extends RuntimeException { }'''})
    responses = result["code_inventory.json"]["apis"][0]["fields"]["responses"]
    assert any(item["status_code"] == "404" for item in responses)


def test_throws_declaration_alone_does_not_add_exception_response():
    result = _scan({"app/src/main/java/x/Shop.java": '''package x;
        @RestController class Shop {
          private ItemService service;
          @GetMapping("/item") String item() { return service.find(); }
        }
        class ItemService { String find() throws MissingItem { return "ok"; } }
        @ResponseStatus(HttpStatus.NOT_FOUND)
        class MissingItem extends RuntimeException { }'''})
    responses = result["code_inventory.json"]["apis"][0]["fields"]["responses"]
    assert {item["status_code"] for item in responses} == {"200"}


def test_exception_handler_without_declared_type_uses_parameter_type():
    result = _scan({"app/src/main/java/x/Shop.java": '''package x;
        @RestController class Shop {
          @GetMapping("/item") String item() { throw new MissingItem(); }
          @ExceptionHandler @ResponseStatus(HttpStatus.NOT_FOUND)
          String missing(MissingItem error) { return "missing"; }
        }
        class MissingItem extends RuntimeException { }'''})
    responses = result["code_inventory.json"]["apis"][0]["fields"]["responses"]
    assert {item["status_code"] for item in responses} == {"200", "404"}


def test_exception_handler_can_handle_declared_supertype():
    result = _scan({"app/src/main/java/x/Shop.java": '''package x;
        @RestController class Shop {
          @GetMapping("/item") String item() { throw new MissingItem(); }
        }
        class MissingItem extends RuntimeException { }
        @RestControllerAdvice class Errors {
          @ExceptionHandler(Exception.class) @ResponseStatus(HttpStatus.BAD_REQUEST)
          String any(Exception error) { return "error"; }
        }'''})
    responses = result["code_inventory.json"]["apis"][0]["fields"]["responses"]
    assert {item["status_code"] for item in responses} == {"200", "400"}


def test_controller_catch_around_service_call_prevents_exception_response():
    result = _scan({"app/src/main/java/x/Shop.java": '''package x;
        @RestController class Shop {
          private ItemService service;
          @GetMapping("/item") String item() {
            try { return service.find(); }
            catch (MissingItem error) { return "fallback"; }
          }
        }
        class ItemService { String find() { throw new MissingItem(); } }
        class MissingItem extends RuntimeException { }
        @RestControllerAdvice class Errors {
          @ExceptionHandler(MissingItem.class) @ResponseStatus(HttpStatus.NOT_FOUND)
          String missing(MissingItem error) { return "missing"; }
        }'''})
    responses = result["code_inventory.json"]["apis"][0]["fields"]["responses"]
    assert {item["status_code"] for item in responses} == {"200"}


def test_ambiguous_global_advices_do_not_pick_arbitrary_status():
    result = _scan({"app/src/main/java/x/Shop.java": '''package x;
        @RestController class Shop {
          @GetMapping("/item") String item() { throw new MissingItem(); }
        }
        class MissingItem extends RuntimeException { }
        @RestControllerAdvice class First {
          @ExceptionHandler(MissingItem.class) @ResponseStatus(HttpStatus.NOT_FOUND)
          String missing(MissingItem error) { return "missing"; }
        }
        @RestControllerAdvice class Second {
          @ExceptionHandler(MissingItem.class) @ResponseStatus(HttpStatus.CONFLICT)
          String missing(MissingItem error) { return "other"; }
        }'''})
    inventory = result["code_inventory.json"]
    assert {item["status_code"] for item in inventory["apis"][0]["fields"]["responses"]} == {"200"}
    assert any(issue["code"] == "EXCEPTION_RESPONSE_UNRESOLVED" for issue in inventory["scan"]["issues"])


def test_mapping_arrays_keep_template_braces_and_deduplicate_same_declaration():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController class C {
          @GetMapping(path = {"/items/{id}", "/items/{id}", "/items/{id}/details"})
          String get(@PathVariable String id) { return id; }
        }'''})
    apis = result["code_inventory.json"]["apis"]
    assert [api["path"] for api in apis] == ["/items/{id}", "/items/{id}/details"]
    assert not any(issue["code"] == "API_DUPLICATE" for issue in result["code_inventory.json"]["scan"]["issues"])


def test_imported_constants_resolve_by_declaring_type():
    result = _scan({
        "app/src/main/java/a/Paths.java": '''package a; public class Paths {
           public static final String ROOT = "/a";
           public static final String ITEM = ROOT + "/{id}";
        }''',
        "app/src/main/java/b/Paths.java": 'package b; public class Paths { public static final String ITEM = "/wrong"; }',
        "app/src/main/java/x/C.java": '''package x; import static a.Paths.ITEM;
              @RestController class C { @GetMapping(ITEM) String get(@PathVariable String id) { return ""; } }''',
    })
    assert result["code_inventory.json"]["apis"][0]["path"] == "/a/{id}"


def test_different_handlers_with_same_mapping_keep_both_and_omit_openapi_operation():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
      @RestController class C {
        @GetMapping("/x") String a() { return "a"; }
        @GetMapping("/x") String b() { return "b"; }
      }'''})
    inv = result["code_inventory.json"]
    assert len(inv["apis"]) == 2
    assert any(issue["code"] == "API_DUPLICATE" for issue in inv["scan"]["issues"])
    assert "/x" not in result["OpenAPI/app.json"]["paths"]


def test_openapi_declares_route_variable_even_when_handler_does_not_bind_it():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
      @RestController class C {
        @DeleteMapping("/articles/{slug}/comments/{id}")
        void delete(@PathVariable("id") int commentId) { }
      }'''})
    operation = result["OpenAPI/app.json"]["paths"]["/articles/{slug}/comments/{id}"]["delete"]
    parameters = {(item["in"], item["name"]): item for item in operation["parameters"]}
    assert parameters[("path", "id")]["schema"] == {"type": "integer"}
    assert parameters[("path", "slug")]["required"] is True
    assert parameters[("path", "slug")]["schema"] == {"type": "string", "x-sade-unknown": "unresolved"}


def test_unresolved_spring_placeholder_is_not_emitted_as_openapi_path():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
      @RestController class C {
        @GetMapping("${arch-forge.idempotent.base-path}/token") String get() { return "ok"; }
      }'''})
    assert result["code_inventory.json"]["apis"][0]["path"] == "/${arch-forge.idempotent.base-path}/token"
    generated = result["OpenAPI/app.json"]
    assert generated["paths"] == {}
    assert any(issue["code"] == "OPENAPI_MAPPING_UNRESOLVED" for issue in generated["x-sade"]["scan"]["issues"])


def test_restclient_chains_keep_each_method_and_uri_together():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
       @RestController class C {
         private RestClient client;
         @GetMapping("/start") String run() {
           client.post().uri("https://one.example/orders").retrieve().body(String.class);
           client.delete().uri("https://two.example/items/{id}", 1).retrieve().toBodilessEntity();
           return "ok";
         }
       }'''})
    flow = result["code_flow.json"]
    calls = [e for e in flow["edges"] if e["kind"] == "http_call"]
    assert {(e["http_call"]["method"], e["http_call"]["path"], flow["nodes"][e["to"]]["host"])
            for e in calls} == {("POST", "/orders", "one.example"),
                               ("DELETE", "/items/{id}", "two.example")}


def test_restclient_direct_uri_constant_resolves_external_endpoint():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
        @RestController class C {
          private static final String URL = "https://api.example.test/check";
          private RestClient client;
          @GetMapping("/start") String run() {
            return client.post().uri(URL).retrieve().body(String.class);
          }
        }'''})
    flow = result["code_flow.json"]
    edge = next(e for e in flow["edges"] if e["kind"] == "http_call")
    assert edge["http_call"]["path"] == "/check"
    assert flow["nodes"][edge["to"]]["host"] == "api.example.test"


def test_duplicate_simple_dto_names_follow_imported_package():
    result = _scan({
        "app/src/main/java/a/Result.java": 'package a; public record Result(String alpha) {}',
        "app/src/main/java/b/Result.java": 'package b; public record Result(String beta) {}',
        "app/src/main/java/x/C.java": '''package x; import b.Result;
          @RestController class C { @GetMapping("/x") Result get() { return null; } }''',
    })
    inv = result["code_inventory.json"]
    ref = inv["apis"][0]["fields"]["responses"][0]["body"]["content"][0]["schema"]["$ref"]
    assert inv["$defs"][ref.removeprefix("#/$defs/")]["properties"] == {"beta": {"type": "string"}}
    assert not any(issue["code"] == "DUPLICATE_TYPE" for issue in inv["scan"]["issues"])


def test_restclient_uri_builder_uses_declared_configuration_property():
    result = _scan({
        "app/src/main/resources/application.properties": "payments.base-url=https://pay.example/api\n",
        "common/src/main/java/x/ClientUrls.java": '''package x;
          @ConfigurationProperties(prefix="payments") public record ClientUrls(String baseUrl) {}''',
        "app/src/main/java/x/C.java": '''package x;
          @RestController class C {
            private RestClient client; private ClientUrls urls;
            @GetMapping("/start") String run() {
              URI target = UriComponentsBuilder.fromUriString(urls.baseUrl()).path("/capture/{id}").buildAndExpand(1).toUri();
              return client.post().uri(target).retrieve().body(String.class);
            }
          }''',
    })
    flow = result["code_flow.json"]
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert edge["http_call"] == {"method": "POST", "path": "/api/capture/{id}", "library": "RestClient"}
    assert flow["nodes"][edge["to"]]["host"] == "pay.example"
    assert any(evidence["file"].endswith("application.properties") for evidence in edge["evidence"])


def test_restclient_unresolved_url_keeps_call_without_fake_destination():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
       @RestController class C {
         private RestClient client;
         @GetMapping("/start") String run() {
           return client.get().uri(dynamicUrl()).retrieve().body(String.class);
         }
       }'''})
    flow = result["code_flow.json"]
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert edge["to"] is None and edge["resolution"] == "unresolved"
    assert edge["http_call"]["method"] == "GET"


def test_controller_graph_follows_local_method_and_method_reference():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
      @RestController class C {
        private RestClient client;
        @GetMapping("/a") String a() { return lookup(); }
        @GetMapping("/b") String b() {
          java.util.List.of(1).stream().map(this::lookup).toList(); return "ok";
        }
        String lookup() { return client.get().uri("https://api.example/x").retrieve().body(String.class); }
      }'''})
    edges = [e for e in result["code_flow.json"]["edges"] if e["kind"] == "http_call"]
    assert {e["entry_api"]["path"] for e in edges} == {"/a", "/b"}


def test_compose_environment_overrides_configuration_property_without_guessing():
    java = '''package x;
      @RestController class C {
        private RestClient client; private ClientUrls urls;
        @GetMapping("/start") String run() {
          return client.get().uri(UriComponentsBuilder.fromUriString(urls.baseUrl()).path("/x").build().toUri()).retrieve().body(String.class);
        }
      }'''
    base = {
        "app/src/main/resources/application.properties": "payments.base-url=https://old.example/api\n",
        "app/src/main/java/x/ClientUrls.java": 'package x; @ConfigurationProperties(prefix="payments") record ClientUrls(String baseUrl) {}',
        "app/src/main/java/x/C.java": java,
    }
    resolved = _scan({**base, "compose.yml": '''services:
      app:
        build: ./app
        environment:
          PAYMENTS_BASEURL: https://new.example/api
    '''})["code_flow.json"]
    edge = next(e for e in resolved["edges"] if e["kind"] == "http_call")
    assert resolved["nodes"][edge["to"]]["host"] == "new.example"
    unknown = _scan({**base, "compose.yml": '''services:
      app:
        build: ./app
        environment:
          PAYMENTS_BASEURL: ${PAYMENTS_BASEURL}
    '''})["code_flow.json"]
    edge = next(e for e in unknown["edges"] if e["kind"] == "http_call")
    assert edge["to"] is None and edge["resolution"] == "unresolved"
    assert edge["http_call"]["path"] == "/x"


def test_value_placeholder_resolves_declared_property_without_guessing_runtime_value():
    result = _scan({
        "app/src/main/resources/application.properties": "payments.base-url=https://pay.example/api\n",
        "app/src/main/java/x/C.java": '''package x;
          @RestController class C {
            @Value("${payments.base-url}") private String baseUrl;
            private RestClient client;
            @GetMapping("/start") String run() {
              URI uri = UriComponentsBuilder.fromUriString(baseUrl).path("/capture").build().toUri();
              return client.post().uri(uri).retrieve().body(String.class);
            }
          }''',
    })
    flow = result["code_flow.json"]
    edge = next(e for e in flow["edges"] if e["kind"] == "http_call")
    assert flow["nodes"][edge["to"]]["host"] == "pay.example"
    assert edge["http_call"]["path"] == "/api/capture"


def test_declared_restclient_call_without_handler_keeps_unknown_entry():
    result = _scan({"app/src/main/java/x/ClientService.java": '''package x;
       @Service class ClientService {
         private RestClient client;
         String send() { return client.post().uri("https://api.example/send").retrieve().body(String.class); }
       }'''})
    flow = result["code_flow.json"]
    edge = next(e for e in flow["edges"] if e["kind"] == "http_call")
    assert "entry_api" not in edge
    assert edge["http_call"]["path"] == "/send"
    assert any(issue["code"] == "ENTRY_API_UNRESOLVED" for issue in flow["scan"]["issues"])


def test_restclient_chain_can_have_configuration_before_uri():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
       @RestController class C {
         private RestClient client;
         @GetMapping("/start") String run() {
           return client.get().accept(MediaType.APPLICATION_JSON).uri("https://api.example/data").retrieve().body(String.class);
         }
       }'''})
    calls = [e for e in result["code_flow.json"]["edges"] if e["kind"] == "http_call"]
    assert len(calls) == 1
    assert calls[0]["http_call"]["method"] == "GET"
    assert calls[0]["http_call"]["path"] == "/data"


def test_uri_builder_path_uses_constant_and_simple_dynamic_segment():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
       @RestController class C {
         static final String BASE = "/items/{id}";
         private RestClient client;
         @GetMapping("/start") String run(String id) {
           URI a = UriComponentsBuilder.fromUriString("https://api.example").path(BASE).buildAndExpand(id).toUri();
           URI b = UriComponentsBuilder.fromUriString("https://api.example").path("/items/" + id).build().toUri();
           client.get().uri(a).retrieve().body(String.class);
           return client.delete().uri(b).retrieve().body(String.class);
         }
       }'''})
    paths = {(e["http_call"]["method"], e["http_call"]["path"])
             for e in result["code_flow.json"]["edges"] if e["kind"] == "http_call"}
    assert paths == {("GET", "/items/{id}"), ("DELETE", "/items/{id}")}


def test_same_qualified_constant_in_different_modules_stays_in_module_scope():
    result = _scan({
        "one/src/main/java/x/Paths.java": 'package x; class Paths { static final String BASE = "/one"; }',
        "one/src/main/java/x/C.java": 'package x; @RestController class C { @GetMapping(Paths.BASE) String a() { return ""; } }',
        "two/src/main/java/x/Paths.java": 'package x; class Paths { static final String BASE = "/two"; }',
        "two/src/main/java/x/C.java": 'package x; @RestController class C { @GetMapping(Paths.BASE) String b() { return ""; } }',
    })
    by_file = {api["code"]["file"]: api["path"] for api in result["code_inventory.json"]["apis"]}
    assert by_file["one/src/main/java/x/C.java"] == "/one"
    assert by_file["two/src/main/java/x/C.java"] == "/two"


def test_same_qualified_dto_in_different_modules_has_separate_definitions():
    result = _scan({
        "one/src/main/java/x/Result.java": 'package x; record Result(String first) {}',
        "one/src/main/java/x/C.java": 'package x; @RestController class C { @GetMapping("/one") Result a() { return null; } }',
        "two/src/main/java/x/Result.java": 'package x; record Result(String second) {}',
        "two/src/main/java/x/C.java": 'package x; @RestController class C { @GetMapping("/two") Result b() { return null; } }',
    })
    inv = result["code_inventory.json"]
    by_path = {api["path"]: api for api in inv["apis"]}
    first_ref = by_path["/one"]["fields"]["responses"][0]["body"]["content"][0]["schema"]["$ref"]
    second_ref = by_path["/two"]["fields"]["responses"][0]["body"]["content"][0]["schema"]["$ref"]
    assert first_ref != second_ref
    assert "first" in inv["$defs"][first_ref.removeprefix("#/$defs/")]["properties"]
    assert "second" in inv["$defs"][second_ref.removeprefix("#/$defs/")]["properties"]


def test_ambiguous_static_wildcard_constant_is_unresolved():
    result = _scan({
        "app/src/main/java/a/A.java": 'package a; public class A { public static final String URL = "/a"; }',
        "app/src/main/java/b/B.java": 'package b; public class B { public static final String URL = "/b"; }',
        "app/src/main/java/x/C.java": '''package x; import static a.A.*; import static b.B.*;
          @RestController class C { @GetMapping(URL) String get() { return ""; } }''',
    })
    inv = result["code_inventory.json"]
    assert inv["apis"][0]["path"] is None
    assert any(issue["code"] == "API_MAPPING_UNRESOLVED" for issue in inv["scan"]["issues"])


def test_request_mapping_method_array_uses_declared_methods():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
       @RestController class C {
         @RequestMapping(path="/items", method={RequestMethod.GET, RequestMethod.POST})
         String run() { return ""; }
       }'''})
    assert {(api["method"], api["path"]) for api in result["code_inventory.json"]["apis"]} == {
        ("GET", "/items"), ("POST", "/items")}


def test_request_mapping_static_imported_method_is_not_unrestricted():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
       import static org.springframework.web.bind.annotation.RequestMethod.GET;
       @RestController class C {
         @RequestMapping(path="/items", method=GET) String run() { return ""; }
       }'''})
    assert result["code_inventory.json"]["apis"][0]["method"] == "GET"


def test_unresolved_api_type_issue_keeps_source_location():
    result = _scan({"app/src/main/java/x/C.java": '''package x;
       @RestController class C {
         @GetMapping("/x") UnknownType run() { return null; }
       }'''})
    issues = result["code_inventory.json"]["scan"]["issues"]
    issue = next(item for item in issues if item["code"] == "TYPE_UNRESOLVED" and item["at"].startswith("/apis/"))
    assert "C.java:3" in issue["detail"]


# Missed-API regressions found by the Spring Boot benchmark (codescan-benchmark, 2026-11-18).

def _routes(result):
    return {(api["method"], api["path"]) for api in result["code_inventory.json"]["apis"]}


def test_class_mapping_without_leading_slash_is_served_under_slash():
    # train-ticket ConfigController, jasper, flight-search-api: Spring serves "api/v1/x" at /api/v1/x.
    result = _scan({"src/main/java/x/App.java": '''package x;
        @SpringBootApplication class App {}''',
        "src/main/java/x/P.java": '''package x;
        @RestController @RequestMapping(value = "api/problem") class P {
          @GetMapping("/{code}") String get(@PathVariable String code) { return code; }
          @PostMapping("{code}") String post(@PathVariable String code) { return code; }
        }'''})
    assert _routes(result) == {("GET", "/api/problem/{code}"), ("POST", "/api/problem/{code}")}


def test_mapping_annotation_with_space_before_arguments():
    # digitalbanking BankingController: @GetMapping (value = "/send")
    result = _scan({"src/main/java/x/C.java": '''package x;
        @RestController class C {
          @GetMapping (value = "/send") String send() { return "ok"; }
          @GetMapping ("/report") String report() { return "ok"; }
        }'''})
    assert _routes(result) == {("GET", "/send"), ("GET", "/report")}


def test_path_variable_not_in_route_keeps_the_scan_and_the_api():
    # train-ticket StationFoodController: route {stationId}, parameter stationName. The whole scan used to fail.
    result = _scan({"src/main/java/x/C.java": '''package x;
        @RestController class C {
          @GetMapping("/stores/{stationId}") String get(@PathVariable String stationName) { return "ok"; }
          @GetMapping("/ok") String ok() { return "ok"; }
        }'''})
    assert result["code_inventory.json"]["scan"]["status"] != "failed"
    assert _routes(result) == {("GET", "/stores/{stationId}"), ("GET", "/ok")}
    operation = result["OpenAPI/service.json"]["paths"]["/stores/{stationId}"]["get"]
    assert [p["name"] for p in operation["parameters"] if p["in"] == "path"] == ["stationId"]
    issues = result["OpenAPI/service.json"]["x-sade"]["scan"]["issues"]
    assert any(issue["code"] == "PATH_PARAMETER_UNMATCHED" for issue in issues)


def test_non_ascii_class_name_gives_a_valid_schema_name():
    # tiltaksgjennomforing EndreMål: the schema name broke OpenAPI validation and the whole scan.
    result = _scan({"src/main/java/x/EndreMål.java": '''package x;
        public class EndreMål { public String value; }''',
        "src/main/java/x/C.java": '''package x;
        @RestController class C {
          @PostMapping("/mal") String post(@RequestBody EndreMål body) { return "ok"; }
        }'''})
    assert result["code_inventory.json"]["scan"]["status"] != "failed"
    assert _routes(result) == {("POST", "/mal")}
    names = result["OpenAPI/service.json"].get("components", {}).get("schemas", {})
    assert names and all(name.isascii() for name in names)


def test_non_ascii_schema_names_keep_distinct_dto_fields():
    result = _scan({
        "src/main/java/x/Dtos.java": """package x;
            class EndreMål { String first; }
            class EndreMøl { String second; }
            class x_EndreM_l { String third; }""",
        "src/main/java/x/C.java": """package x;
            @RestController class C {
                @PostMapping(path = "/first", consumes = "application/json") void first(@RequestBody EndreMål body) {}
                @PostMapping(path = "/second", consumes = "application/json") void second(@RequestBody EndreMøl body) {}
                @PostMapping(path = "/third", consumes = "application/json") void third(@RequestBody x_EndreM_l body) {}
            }""",
        "src/main/resources/application.yml": "spring:\n  application:\n    name: service\n",
    })
    spec = result["OpenAPI/service.json"]
    for field in ("first", "second", "third"):
        content = spec["paths"][f"/{field}"]["post"]["requestBody"]["content"]
        ref = next(iter(content.values()))["schema"]["$ref"]
        name = ref.rsplit("/", 1)[-1]
        assert set(spec["components"]["schemas"][name]["properties"]) == {field}
