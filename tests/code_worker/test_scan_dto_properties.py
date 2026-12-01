"""Request and response property extraction through the normal Spring scan entry point."""

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def scan_models(controller_methods: str, models: str, files: dict[str, str] | None = None) -> dict:
    snapshot = SourceSnapshot(
        "example/shop", "https://github.com/example/shop", "a" * 40, None,
        {"src/main/java/shop/OrderController.java":
         "package shop; @RestController class OrderController {" + controller_methods + "}",
         "src/main/java/shop/Models.java": "package shop; " + models, **(files or {})},
    )
    return scan_snapshot(snapshot, "dto-accuracy")


def test_dto_fields_include_inheritance_and_merge_jackson_accessors():
    result = scan_models(
        """
        @GetMapping(path="/order", produces="application/json")
        OrderDto order() { return new OrderDto(); }
        """,
        """
        class OrderDto extends base.BaseDto {
            public String name;
            public String getName() { return name; }
            @JsonProperty("display_name") public String getDisplayName() { return name; }
            public String ignored;
            @JsonIgnore public String getIgnored() { return ignored; }
            public static final String VERSION = "v1";
            public static String getStaticValue() { return VERSION; }
        }
        """,
        {
            "src/main/java/base/BaseDto.java": """package base;
                import shapes.Address;
                class BaseDto {
                    @NotNull public Address address;
                    private String internalField;
                }
                """,
            "src/main/java/shapes/Address.java": "package shapes; class Address { public String postalCode; }",
        },
    )

    definitions = result["code_inventory.json"]["$defs"]
    assert definitions["OrderDto.response"]["properties"] == {
        "address": {"$ref": "#/$defs/Address"},
        "name": {"type": "string"},
        "display_name": {"type": "string"},
    }
    assert definitions["Address"]["properties"] == {"postalCode": {"type": "string"}}
    assert result["OpenAPI/service.json"]["components"]["schemas"]["OrderDto.response"]["required"] == ["address"]


def test_same_nested_dto_has_separate_request_and_response_fields():
    result = scan_models(
        """
        @PostMapping(path="/account", consumes="application/json", produces="application/json")
        AccountList update(@RequestBody AccountList request) { return request; }
        """,
        """
        class AccountList { public List<Account> accounts; }
        class Account {
            @JsonProperty(value="account_id", access=JsonProperty.Access.READ_ONLY) public long id;
            @NotBlank @JsonProperty(access=JsonProperty.Access.WRITE_ONLY) public String password;
            public String name;
            public Account manager;
            public String getDisplayName() { return name; }
            public void setInviteCode(String value) {}
        }
        """,
    )

    inventory = result["code_inventory.json"]
    api = inventory["apis"][0]
    assert api["fields"]["request"]["body"]["content"][0]["schema"] == {"$ref": "#/$defs/AccountList.request"}
    assert api["fields"]["responses"][0]["body"]["content"][0]["schema"] == {"$ref": "#/$defs/AccountList.response"}
    schemas = inventory["$defs"]
    for direction in ("request", "response"):
        assert schemas[f"AccountList.{direction}"]["properties"]["accounts"]["items"] == {
            "$ref": f"#/$defs/Account.{direction}",
        }
        assert schemas[f"Account.{direction}"]["properties"]["manager"] == {"$ref": f"#/$defs/Account.{direction}"}
    assert "Account" not in schemas
    assert set(schemas["Account.request"]["properties"]) == {"password", "name", "manager", "inviteCode"}
    assert set(schemas["Account.response"]["properties"]) == {"account_id", "name", "manager", "displayName"}
    openapi = result["OpenAPI/service.json"]["components"]["schemas"]
    assert openapi["Account.request"]["required"] == ["password"]
    assert "required" not in openapi["Account.response"]


def test_jackson_split_accessors_can_explicitly_preserve_one_direction():
    result = scan_models(
        """
        @PostMapping(path="/credentials", consumes="application/json", produces="application/json")
        Credentials update(@RequestBody Credentials input) { return input; }
        """,
        """
        class Credentials {
            private String password;
            private String label;
            @JsonIgnore public String getPassword() { return password; }
            @JsonProperty("new_password") @NotBlank public void setPassword(String value) { password = value; }
            @JsonProperty("display_label") public String getLabel() { return label; }
            @JsonIgnore public void setLabel(String value) { label = value; }
            @JsonIgnore @JsonProperty("ignored") public String getInternal() { return "internal"; }
            public void setInternal(String value) {}
        }
        """,
    )

    schemas = result["OpenAPI/service.json"]["components"]["schemas"]
    assert set(schemas["Credentials.request"]["properties"]) == {"new_password"}
    assert schemas["Credentials.request"]["required"] == ["new_password"]
    assert set(schemas["Credentials.response"]["properties"]) == {"display_label"}


def test_model_attribute_keeps_fields_filtered_only_from_json_bodies():
    result = scan_models(
        """
        @GetMapping(path="/search", produces="application/json")
        Filter search(@ModelAttribute SearchForm form) { return form.filter; }
        @PostMapping(path="/filter", consumes="application/json", produces="application/json")
        SearchForm filter(@RequestBody SearchForm form) { return form; }
        """,
        """
        class SearchForm { public Filter filter; }
        class Filter {
            @JsonProperty(access=JsonProperty.Access.READ_ONLY) public long id;
            public void setId(long id) { this.id = id; }
            @JsonProperty(access=JsonProperty.Access.WRITE_ONLY) public String token;
        }
        """,
    )

    spec = result["OpenAPI/service.json"]
    search = spec["paths"]["/search"]["get"]
    assert search["parameters"][0]["schema"] == {"$ref": "#/components/schemas/SearchForm"}
    assert spec["paths"]["/filter"]["post"]["requestBody"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/SearchForm.request",
    }
    schemas = spec["components"]["schemas"]
    for suffix, fields in (("", {"id", "token"}), (".request", {"token"}), (".response", {"id"})):
        assert schemas[f"SearchForm{suffix}"]["properties"]["filter"] == {
            "$ref": f"#/components/schemas/Filter{suffix}",
        }
        assert set(schemas[f"Filter{suffix}"]["properties"]) == fields


_MVC_APP = "package shop; @SpringBootApplication class Shop {}"
_MAVEN_WEB = """
    <project>
      <dependencies>
        <dependency>
          <groupId>org.springframework.boot</groupId>
          <artifactId>spring-boot-starter-web</artifactId>
        </dependency>
      </dependencies>
    </project>
"""


@pytest.mark.parametrize("build_name, build", [
    ("pom.xml", _MAVEN_WEB),
    ("build.gradle.kts", 'dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }'),
])
def test_plain_dto_body_appears_in_openapi_with_evidenced_mvc_json_defaults(build_name, build):
    result = scan_models(
        """
        @PostMapping("/orders")
        ResponseEntity<OrderDto> order(@RequestBody OrderDto body) { return ResponseEntity.ok(body); }
        @GetMapping("/status")
        String status() { return "ok"; }
        """,
        "class OrderDto { public String name; }",
        {"src/main/java/shop/Shop.java": _MVC_APP, build_name: build},
    )
    spec = result["OpenAPI/service.json"]["paths"]
    order = spec["/orders"]["post"]
    expected = {"schema": {"$ref": "#/components/schemas/OrderDto"}, "x-sade-inferred-media-type": True}
    assert order["requestBody"]["content"]["application/json"] == expected
    assert order["responses"]["200"]["content"]["application/json"] == expected
    assert "content" not in spec["/status"]["get"]["responses"]["200"]
    # The inferred representation is supplementary. The source inventory retains the original evidence.
    input_media = result["code_inventory.json"]["apis"][0]["fields"]["request"]["body"]["content"][0]["media_type"]
    assert input_media is None


@pytest.mark.parametrize("other_files, mapping", [
    ({"src/main/java/shop/Mvc.java": "package shop; @Configuration @EnableWebMvc class Mvc {}"},
     '@PostMapping("/orders")'),
    ({"src/main/resources/application.properties": "spring.mvc.converters.preferred-json-mapper=gson"},
     '@PostMapping("/orders")'),
    ({}, '@PostMapping(path="/orders", consumes=Types.CUSTOM, produces=Types.CUSTOM)'),
    ({}, '@PostMapping(path="/orders", headers="Content-Type=application/xml")'),
])
def test_inference_preserves_uncertain_or_override_media_types(other_files, mapping):
    result = scan_models(
        mapping + """
        OrderDto order(@RequestBody OrderDto body) { return body; }
        @PostMapping(path="/xml", consumes="application/xml", produces="application/xml")
        OrderDto xml(@RequestBody OrderDto body) { return body; }
        """,
        "class OrderDto { public String name; }",
        {"src/main/java/shop/Shop.java": _MVC_APP, "pom.xml": _MAVEN_WEB, **other_files},
    )
    spec = result["OpenAPI/service.json"]["paths"]
    order = spec["/orders"]["post"]
    assert "requestBody" not in order
    assert "content" not in order["responses"]["200"]
    assert set(spec["/xml"]["post"]["requestBody"]["content"]) == {"application/xml"}


def test_generic_wrapper_argument_resolves_from_the_controller_imports():
    # CommonResult<T> lives in another package and does not import the DTO; the controller does.
    snapshot = SourceSnapshot(
        "example/shop", "https://github.com/example/shop", "a" * 40, None,
        {
            "src/main/java/shop/api/MemberController.java": """package shop.api;
                import shop.common.CommonResult;
                import shop.common.CommonPage;
                import shop.model.Member;
                @RestController class MemberController {
                    @GetMapping(path="/member", produces="application/json")
                    CommonResult<Member> member() { return null; }
                    @GetMapping(path="/members", produces="application/json")
                    CommonResult<CommonPage<Member>> members() { return null; }
                }
                """,
            "src/main/java/shop/common/CommonResult.java": """package shop.common;
                public class CommonResult<T> { private long code; private String message; private T data;
                    public long getCode() { return code; } public String getMessage() { return message; }
                    public T getData() { return data; } }
                """,
            "src/main/java/shop/common/CommonPage.java": """package shop.common;
                import java.util.List;
                public class CommonPage<T> { private Integer total; private List<T> list;
                    public Integer getTotal() { return total; } public List<T> getList() { return list; } }
                """,
            "src/main/java/shop/model/Member.java": """package shop.model;
                public class Member { private String email; private String phone;
                    public String getEmail() { return email; } public String getPhone() { return phone; } }
                """,
        },
    )

    definitions = scan_snapshot(snapshot, "dto-accuracy")["code_inventory.json"]["$defs"]

    assert definitions["CommonResult_Member"]["properties"]["data"] == {"$ref": "#/$defs/Member"}
    assert definitions["CommonPage_Member"]["properties"]["list"] == {"type": "array", "items": {"$ref": "#/$defs/Member"}}
    assert definitions["CommonResult_CommonPage_Member"]["properties"]["data"] == {"$ref": "#/$defs/CommonPage_Member"}
    assert set(definitions["Member"]["properties"]) == {"email", "phone"}
