"""Ground truth set and precision/recall measurement for the privacy taint analysis.

Each scenario is a small Spring Boot project with annotated expected flows.
Expected flows: (field, types, sink_kind, function) tuples.
Expected non-flows: patterns that should NOT appear (false positive guards).

Run with:  pytest tests/code_worker/test_taint_accuracy.py -v
"""
import textwrap

import pytest
from dataclasses import dataclass

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


POM = '<project><artifactId>truth</artifactId></project>'


def _scan(files, rules=None):
    snapshot = SourceSnapshot("acme/truth", "https://github.com/acme/truth", "a" * 40, None,
                              {path: textwrap.dedent(text) for path, text in files.items()})
    return scan_snapshot(snapshot, "truth-scan", sensitive_rules=rules)


def _flows(artifacts):
    return {(f["source"]["field"], tuple(f["source"]["types"]), f["sink"]["kind"], f["sink"]["function"])
            for f in artifacts["code_flow.json"]["privacy_flows"]["flows"]}


def _taint(artifacts, path):
    return next((api["code"]["privacy_taint"] for api in artifacts["code_inventory.json"]["apis"]
                 if api["path"] == path), None)


# ---------------------------------------------------------------------------
# Ground truth scenarios
# ---------------------------------------------------------------------------

@dataclass
class Scenario:
    name: str
    files: dict
    expected_flows: set  # (field, types_tuple, sink_kind, function)
    expected_absent: set  # patterns that must NOT appear
    rules: dict | None = None


SCENARIOS = [
    # 1. Direct parameter to log
    Scenario(
        name="direct_param_to_log",
        files={
            "pom.xml": POM,
            "src/main/java/truth/SearchController.java": """
                package truth;
                import org.springframework.web.bind.annotation.*;
                import org.slf4j.*;
                @RestController public class SearchController {
                    private static final Logger log = LoggerFactory.getLogger(SearchController.class);
                    @GetMapping("/search")
                    public String search(@RequestParam String email, @RequestParam String query) {
                        log.info("searching for {}", email);
                        return query;
                    }
                }
            """,
        },
        expected_flows={("email", ("email",), "log", "SearchController.search")},
        expected_absent={("query", ("email",), "log", "SearchController.search")},
    ),

    # 2. Multi-hop: param → local → service → database
    Scenario(
        name="multihop_to_database",
        files={
            "pom.xml": POM,
            "src/main/java/truth/RegRequest.java": """
                package truth;
                public class RegRequest {
                    private String email; private String plan;
                    public String getEmail() { return email; }
                    public String getPlan() { return plan; }
                }
            """,
            "src/main/java/truth/RegController.java": """
                package truth;
                import org.springframework.web.bind.annotation.*;
                @RestController public class RegController {
                    private final RegService service;
                    RegController(RegService service) { this.service = service; }
                    @PostMapping("/register")
                    public String register(@RequestBody RegRequest req) {
                        String mail = req.getEmail();
                        service.save(mail);
                        return "ok";
                    }
                }
            """,
            "src/main/java/truth/RegService.java": """
                package truth;
                public class RegService {
                    private final UserRepo repo;
                    RegService(UserRepo repo) { this.repo = repo; }
                    public void save(String email) { repo.save(new User(email)); }
                }
            """,
            "src/main/java/truth/UserRepo.java":
                "package truth;\npublic interface UserRepo extends org.springframework.data.jpa.repository.JpaRepository<User, Long> {}\n",
            "src/main/java/truth/User.java":
                "package truth;\n@jakarta.persistence.Entity\npublic class User { String email; }\n",
        },
        expected_flows={("email", ("email",), "database", "RegService.save")},
        expected_absent={("plan", ("email",), "database", "RegService.save")},
    ),

    # 3. Response sink (return value contains PII)
    Scenario(
        name="response_sink",
        files={
            "pom.xml": POM,
            "src/main/java/truth/ProfileController.java": """
                package truth;
                import org.springframework.web.bind.annotation.*;
                @RestController public class ProfileController {
                    @PostMapping("/profile")
                    public ProfileDto update(@RequestBody ProfileDto dto) {
                        return dto;
                    }
                }
            """,
            "src/main/java/truth/ProfileDto.java": """
                package truth;
                public class ProfileDto {
                    private String phoneNumber; private String nickname;
                    public String getPhoneNumber() { return phoneNumber; }
                    public String getNickname() { return nickname; }
                }
            """,
        },
        expected_flows={("phoneNumber", ("phone",), "response", "ProfileController.update")},
        expected_absent={("nickname", ("phone",), "response", "ProfileController.update")},
    ),

    # 4. HttpServletRequest.getParameter — bag type source
    Scenario(
        name="request_bag_source",
        files={
            "pom.xml": POM,
            "src/main/java/truth/LegacyController.java": """
                package truth;
                import org.springframework.web.bind.annotation.*;
                import org.slf4j.*;
                @RestController public class LegacyController {
                    private static final Logger log = LoggerFactory.getLogger(LegacyController.class);
                    @PostMapping("/legacy")
                    public String legacy(javax.servlet.http.HttpServletRequest request) {
                        log.info("email {}", request.getParameter("email"));
                        log.info("action {}", request.getParameter("action"));
                        return "";
                    }
                }
            """,
        },
        expected_flows={("email", ("email",), "log", "LegacyController.legacy")},
        expected_absent={("action", ("email",), "log", "LegacyController.legacy")},
    ),

    # 5. Non-person type: product fields should not be flagged (except email)
    Scenario(
        name="non_person_precision",
        files={
            "pom.xml": POM,
            "src/main/java/truth/ItemRequest.java": """
                package truth;
                public class ItemRequest {
                    private String name; private String email; private String sku;
                    public String getName() { return name; }
                    public String getEmail() { return email; }
                    public String getSku() { return sku; }
                }
            """,
            "src/main/java/truth/ItemController.java": """
                package truth;
                import org.springframework.web.bind.annotation.*;
                import org.slf4j.*;
                @RestController public class ItemController {
                    private static final Logger log = LoggerFactory.getLogger(ItemController.class);
                    @PostMapping("/items")
                    public String create(@RequestBody ItemRequest req) {
                        log.info("item {} by {}", req.getName(), req.getEmail());
                        log.info("sku {}", req.getSku());
                        return "ok";
                    }
                }
            """,
        },
        expected_flows={("email", ("email",), "log", "ItemController.create")},
        expected_absent={
            ("name", ("name",), "log", "ItemController.create"),
            ("sku", ("email",), "log", "ItemController.create"),
        },
    ),

    # 6. Custom rule: a field not normally sensitive becomes sensitive
    Scenario(
        name="custom_rule_sensitivity",
        files={
            "pom.xml": POM,
            "src/main/java/truth/MemberRequest.java": """
                package truth;
                public class MemberRequest {
                    private String memberCode; private String email;
                    public String getMemberCode() { return memberCode; }
                    public String getEmail() { return email; }
                }
            """,
            "src/main/java/truth/MemberController.java": """
                package truth;
                import org.springframework.web.bind.annotation.*;
                import org.slf4j.*;
                @RestController public class MemberController {
                    private static final Logger log = LoggerFactory.getLogger(MemberController.class);
                    @PostMapping("/members")
                    public String create(@RequestBody MemberRequest req) {
                        log.info("code {}", req.getMemberCode());
                        log.info("mail {}", req.getEmail());
                        return "ok";
                    }
                }
            """,
        },
        rules={"custom_rules": [{"type_id": "rrn", "mode": "field", "names": ["memberCode"], "enabled": True}]},
        expected_flows={
            ("memberCode", ("rrn",), "log", "MemberController.create"),
            ("email", ("email",), "log", "MemberController.create"),
        },
        expected_absent=set(),
    ),

    # 7. Outbound HTTP call sink
    Scenario(
        name="http_outbound_sink",
        files={
            "pom.xml": POM,
            "src/main/java/truth/NotifyController.java": """
                package truth;
                import org.springframework.web.bind.annotation.*;
                import org.springframework.web.client.RestTemplate;
                @RestController public class NotifyController {
                    private final RestTemplate rest = new RestTemplate();
                    @PostMapping("/notify")
                    public String notify(@RequestParam String email) {
                        rest.postForObject("http://mailer/send", email, String.class);
                        return "ok";
                    }
                }
            """,
        },
        expected_flows={("email", ("email",), "http", "NotifyController.notify")},
        expected_absent=set(),
    ),

    # Patterns from real repositories (11-24 review: before the fixes each of these gave no finding)

    # 8. a Java 21 Spring Boot project: a record inside the request record, a check-only compact constructor,
    #    and an argument a HandlerMethodArgumentResolver fills (not request data)
    Scenario(
        name="nested_record_request",
        files={
            "pom.xml": POM,
            "src/main/java/truth/SignupRequest.java": """
                package truth;
                public record SignupRequest(Params user) {
                    public record Params(String email, String username, String password) {}
                }
            """,
            "src/main/java/truth/UserRegistry.java": """
                package truth;
                public record UserRegistry(String email, String username) {
                    public UserRegistry {
                        if (email == null || email.isBlank()) throw new IllegalArgumentException("email");
                    }
                }
            """,
            "src/main/java/truth/AuthToken.java": """
                package truth;
                public class AuthToken { private java.util.UUID userId; }
            """,
            "src/main/java/truth/AuthTokenResolver.java": """
                package truth;
                import org.springframework.web.method.support.HandlerMethodArgumentResolver;
                public class AuthTokenResolver implements HandlerMethodArgumentResolver {
                    public boolean supportsParameter(org.springframework.core.MethodParameter p) {
                        return p.getParameterType().equals(AuthToken.class);
                    }
                }
            """,
            "src/main/java/truth/UserRepository.java": """
                package truth;
                public interface UserRepository { void save(UserRegistry registry); }
            """,
            "src/main/java/truth/UserService.java": """
                package truth;
                @org.springframework.stereotype.Service
                public class UserService {
                    private final UserRepository userRepository = null;
                    public void signup(UserRegistry registry) { userRepository.save(registry); }
                }
            """,
            "src/main/java/truth/UserController.java": """
                package truth;
                import org.springframework.web.bind.annotation.*;
                @RestController public class UserController {
                    private final UserService userService = null;
                    @PostMapping("/users")
                    public void signup(AuthToken token, @RequestBody SignupRequest request) {
                        userService.signup(new UserRegistry(request.user().email(), request.user().username()));
                    }
                }
            """,
        },
        expected_flows={("user.email", ("email",), "database", "UserService.signup")},
        expected_absent={("user.password", ("password",), "database", "UserService.signup")},
    ),

    # 9. a Spring Cloud microservices project: a hand-written mapper filling an entity through setters, the record
    #    accessors around it, and `return repository.save(owner)` answering the request
    Scenario(
        name="mapper_fills_entity",
        files={
            "pom.xml": POM,
            "src/main/java/truth/OwnerRequest.java": """
                package truth;
                public record OwnerRequest(String firstName, String city, String telephone) {}
            """,
            "src/main/java/truth/Owner.java": """
                package truth;
                public class Owner {
                    private String firstName; private String city; private String telephone;
                    public void setFirstName(String firstName) { this.firstName = firstName; }
                    public void setCity(String city) { this.city = city; }
                    public void setTelephone(String telephone) { this.telephone = telephone; }
                }
            """,
            "src/main/java/truth/OwnerEntityMapper.java": """
                package truth;
                @org.springframework.stereotype.Component
                public class OwnerEntityMapper {
                    public Owner map(final Owner owner, final OwnerRequest request) {
                        owner.setCity(request.city());
                        owner.setTelephone(request.telephone());
                        owner.setFirstName(request.firstName());
                        return owner;
                    }
                }
            """,
            "src/main/java/truth/OwnerRepository.java": """
                package truth;
                public interface OwnerRepository extends org.springframework.data.jpa.repository.JpaRepository<Owner, Integer> {}
            """,
            "src/main/java/truth/OwnerResource.java": """
                package truth;
                import org.springframework.web.bind.annotation.*;
                @RestController @RequestMapping("/owners") public class OwnerResource {
                    private final OwnerRepository ownerRepository = null;
                    private final OwnerEntityMapper ownerEntityMapper = null;
                    @PostMapping public Owner createOwner(@RequestBody OwnerRequest ownerRequest) {
                        Owner owner = ownerEntityMapper.map(new Owner(), ownerRequest);
                        return ownerRepository.save(owner);
                    }
                    @PutMapping("/{ownerId}") public void updateOwner(@PathVariable int ownerId, @RequestBody OwnerRequest ownerRequest) {
                        final Owner ownerModel = ownerRepository.findById(ownerId).orElseThrow();
                        ownerEntityMapper.map(ownerModel, ownerRequest);
                        ownerRepository.save(ownerModel);
                    }
                }
            """,
        },
        expected_flows={("telephone", ("phone",), "database", "OwnerResource.createOwner"),
                        ("firstName", ("name",), "database", "OwnerResource.createOwner"),
                        ("telephone", ("phone",), "response", "OwnerResource.createOwner"),
                        ("telephone", ("phone",), "database", "OwnerResource.updateOwner"),
                        ("firstName", ("name",), "database", "OwnerResource.updateOwner")},
        expected_absent={("city", ("address",), "database", "OwnerResource.updateOwner")},
    ),

    # 10. a Spring REST project with generated code: a MapStruct mapper (implementation written at build time), a repository interface
    #     with several implementations, and new ResponseEntity<>(body, status)
    Scenario(
        name="mapstruct_and_response_entity",
        files={
            "pom.xml": POM,
            "src/main/java/truth/OwnerFieldsDto.java": """
                package truth;
                public class OwnerFieldsDto {
                    private String lastName; private String city; private String telephone;
                    public String getLastName() { return lastName; }
                    public String getCity() { return city; }
                    public String getTelephone() { return telephone; }
                }
            """,
            "src/main/java/truth/Owner.java": """
                package truth;
                public class Owner { private String lastName; private String telephone; }
            """,
            "src/main/java/truth/OwnerMapper.java": """
                package truth;
                import org.mapstruct.Mapper;
                @Mapper public interface OwnerMapper {
                    Owner toOwner(OwnerFieldsDto dto);
                    OwnerFieldsDto toOwnerDto(Owner owner);
                }
            """,
            "src/main/java/truth/OwnerRepository.java": """
                package truth;
                public interface OwnerRepository { void save(Owner owner); }
            """,
            "src/main/java/truth/JdbcOwnerRepository.java": """
                package truth;
                public class JdbcOwnerRepository implements OwnerRepository { public void save(Owner owner) {} }
            """,
            "src/main/java/truth/JpaOwnerRepository.java": """
                package truth;
                public class JpaOwnerRepository implements OwnerRepository { public void save(Owner owner) {} }
            """,
            "src/main/java/truth/OwnerController.java": """
                package truth;
                import org.springframework.http.*;
                import org.springframework.web.bind.annotation.*;
                @RestController public class OwnerController {
                    private final OwnerMapper ownerMapper = null;
                    private final OwnerRepository ownerRepository = null;
                    @PostMapping("/api/owners")
                    public ResponseEntity<OwnerFieldsDto> addOwner(@RequestBody OwnerFieldsDto ownerFieldsDto) {
                        String city = ownerFieldsDto.getCity();
                        Owner owner = ownerMapper.toOwner(ownerFieldsDto);
                        this.ownerRepository.save(owner);
                        OwnerFieldsDto body = ownerMapper.toOwnerDto(owner);
                        return new ResponseEntity<>(body, HttpStatus.CREATED);
                    }
                }
            """,
        },
        expected_flows={("telephone", ("phone",), "database", "OwnerController.addOwner"),
                        ("telephone", ("phone",), "response", "OwnerController.addOwner")},
        expected_absent=set(),
    ),

    # 11. the same Spring REST project: the request type is a model openapi-generator writes at build time
    Scenario(
        name="generated_request_model",
        files={
            "pom.xml": """
                <project><artifactId>truth</artifactId><build><plugins><plugin>
                  <groupId>org.openapitools</groupId><artifactId>openapi-generator-maven-plugin</artifactId>
                  <version>7.25.0</version>
                  <executions><execution><configuration>
                    <inputSpec>${project.basedir}/src/main/resources/openapi.yml</inputSpec>
                    <generatorName>spring</generatorName>
                    <apiPackage>truth.api</apiPackage>
                    <modelPackage>truth.dto</modelPackage>
                    <modelNameSuffix>Dto</modelNameSuffix>
                    <configOptions><interfaceOnly>true</interfaceOnly></configOptions>
                  </configuration></execution></executions>
                </plugin></plugins></build></project>
            """,
            "src/main/resources/openapi.yml": """
                openapi: 3.0.1
                info: {title: truth, version: "1"}
                paths:
                  /contacts:
                    post:
                      operationId: addContact
                      requestBody:
                        content:
                          application/json:
                            schema: {$ref: '#/components/schemas/ContactFields'}
                      responses: {'201': {description: created}}
                components:
                  schemas:
                    ContactFields:
                      type: object
                      properties:
                        telephone: {type: string}
                        note: {type: string}
            """,
            "src/main/java/truth/ContactRepository.java": """
                package truth;
                public interface ContactRepository { void save(String telephone); }
            """,
            "src/main/java/truth/ContactController.java": """
                package truth;
                import truth.api.ContactsApi;
                import truth.dto.ContactFieldsDto;
                @org.springframework.web.bind.annotation.RestController
                public class ContactController implements ContactsApi {
                    private final ContactRepository contactRepository = null;
                    public Object addContact(ContactFieldsDto contactFieldsDto) {
                        contactRepository.save(contactFieldsDto.getTelephone());
                        return null;
                    }
                }
            """,
        },
        expected_flows={("telephone", ("phone",), "database", "ContactController.addContact")},
        expected_absent=set(),
    ),
]


# ---------------------------------------------------------------------------
# Precision / recall measurement
# ---------------------------------------------------------------------------

class TaintMetrics:
    def __init__(self):
        self.true_positives = 0
        self.false_positives = 0
        self.false_negatives = 0
        self.true_negatives = 0
        self.details: list[dict] = []

    @property
    def precision(self):
        total = self.true_positives + self.false_positives
        return self.true_positives / total if total > 0 else 1.0

    @property
    def recall(self):
        total = self.true_positives + self.false_negatives
        return self.true_positives / total if total > 0 else 1.0

    @property
    def f1(self):
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) > 0 else 0.0


def measure_scenario(scenario: Scenario) -> TaintMetrics:
    artifacts = _scan(scenario.files, scenario.rules)
    actual = _flows(artifacts)
    metrics = TaintMetrics()

    for expected in scenario.expected_flows:
        if expected in actual:
            metrics.true_positives += 1
        else:
            metrics.false_negatives += 1
            metrics.details.append({"scenario": scenario.name, "type": "FN", "flow": expected})

    for absent in scenario.expected_absent:
        if absent in actual:
            metrics.false_positives += 1
            metrics.details.append({"scenario": scenario.name, "type": "FP", "flow": absent})
        else:
            metrics.true_negatives += 1

    unexpected = actual - scenario.expected_flows
    for flow in unexpected:
        if flow not in scenario.expected_absent:
            metrics.details.append({"scenario": scenario.name, "type": "unexpected", "flow": flow})

    return metrics


# ---------------------------------------------------------------------------
# Tests: each scenario passes individually
# ---------------------------------------------------------------------------

def test_direct_param_to_log():
    m = measure_scenario(SCENARIOS[0])
    assert m.false_negatives == 0, m.details
    assert m.false_positives == 0, m.details


def test_multihop_to_database():
    m = measure_scenario(SCENARIOS[1])
    assert m.false_negatives == 0, m.details
    assert m.false_positives == 0, m.details


def test_response_sink():
    m = measure_scenario(SCENARIOS[2])
    assert m.false_negatives == 0, m.details
    assert m.false_positives == 0, m.details


def test_request_bag_source():
    m = measure_scenario(SCENARIOS[3])
    assert m.false_negatives == 0, m.details
    assert m.false_positives == 0, m.details


def test_non_person_precision():
    m = measure_scenario(SCENARIOS[4])
    assert m.false_negatives == 0, m.details
    assert m.false_positives == 0, m.details


def test_custom_rule_sensitivity():
    m = measure_scenario(SCENARIOS[5])
    assert m.false_negatives == 0, m.details
    assert m.false_positives == 0, m.details


def test_http_outbound_sink():
    m = measure_scenario(SCENARIOS[6])
    assert m.false_negatives == 0, m.details
    assert m.false_positives == 0, m.details


def test_aggregate_taint_precision():
    """Aggregate precision/recall across all ground truth scenarios."""
    total = TaintMetrics()
    for scenario in SCENARIOS:
        m = measure_scenario(scenario)
        total.true_positives += m.true_positives
        total.false_positives += m.false_positives
        total.false_negatives += m.false_negatives
        total.true_negatives += m.true_negatives
        total.details.extend(m.details)
    assert total.precision >= 0.9, f"precision {total.precision:.3f}, FP details: {[d for d in total.details if d['type'] == 'FP']}"
    assert total.recall >= 0.9, f"recall {total.recall:.3f}, FN details: {[d for d in total.details if d['type'] == 'FN']}"
    assert total.f1 >= 0.9, f"F1 {total.f1:.3f}"


def test_real_repository_patterns():
    for scenario in SCENARIOS[7:]:
        m = measure_scenario(scenario)
        assert m.false_negatives == 0, (scenario.name, m.details)
        assert m.false_positives == 0, (scenario.name, m.details)


def test_an_argument_a_resolver_fills_is_not_request_data():
    taint = _taint(_scan(SCENARIOS[7].files), "/users")
    assert "request_fields_partial" not in taint.get("unresolved", [])


def _controller(body):
    return {"pom.xml": POM, "src/main/java/demo/C.java": f'''
        package demo;
        import java.util.concurrent.*;
        @RestController class C {{
            private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(C.class);
            private ExecutorService executor;
            @PostMapping("/x") void x(@RequestParam String email) {{ {body} }}
        }}'''}


def test_a_lambda_that_logs_a_personal_value_is_a_flow():
    for body in ("executor.submit(() -> log.info(email));",
                 "CompletableFuture.runAsync(() -> { log.info(email); });",
                 "java.util.List.of(1, 2).forEach(i -> log.info(email));"):
        assert ("email", ("email",), "log", "C.x") in _flows(_scan(_controller(body))), body


def test_a_lambda_without_personal_values_stays_complete():
    taint = _taint(_scan(_controller('log.info(email); executor.submit(() -> log.info("done"));')), "/x")
    assert taint["status"] == "complete"


def test_a_value_carried_to_the_next_loop_iteration_is_followed():
    artifacts = _scan(_controller('String prev = ""; for (int i = 0; i < 2; i++) { log.info(prev); prev = email; }'))
    assert ("email", ("email",), "log", "C.x") in _flows(artifacts)


def test_values_in_an_array_reach_the_logger():
    artifacts = _scan(_controller('log.info("{}", new Object[]{email});'))
    assert ("email", ("email",), "log", "C.x") in _flows(artifacts)


def test_a_request_map_handed_on_whole_is_not_complete():
    files = {"pom.xml": POM, "src/main/java/demo/C.java": '''
        package demo;
        @RestController class C {
            private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(C.class);
            @PostMapping("/x") void x(@RequestBody java.util.Map<String, String> body) { log.info("{}", body); }
        }'''}
    taint = _taint(_scan(files), "/x")
    assert taint["status"] == "partial" and "request_map_unresolved" in taint["unresolved"]


def test_a_superclass_chain_deeper_than_read_is_not_complete():
    chain = "".join(f"class L{n} extends L{n + 1} {{ String f{n}; }}\n" for n in range(5)) + "class L5 { String email; }\n"
    files = {"pom.xml": POM, "src/main/java/demo/C.java": f'''
        package demo;
        {chain}
        @RestController class C {{
            private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(C.class);
            @PostMapping("/x") void x(@RequestBody L0 body) {{ log.info("ok"); }}
        }}'''}
    taint = _taint(_scan(files), "/x")      # before: not_analyzed, as if the request had no personal field
    assert taint["status"] == "partial" and "request_fields_partial" in taint["unresolved"]


def test_switch_cases_and_for_each_variables_are_followed():
    for body in ("switch (email.length()) { case 1: log.info(email); break; default: log.info(\"none\"); }",
                 "switch (email.length()) { case 1 -> log.info(email); default -> { } }",
                 "String s = switch (email.length()) { case 1 -> email; default -> { yield \"x\"; } }; log.info(s);"):
        artifacts = _scan(_controller(body))
        assert ("email", ("email",), "log", "C.x") in _flows(artifacts), body
    files = {"pom.xml": POM, "src/main/java/demo/C.java": '''
        package demo;
        class Req { java.util.List<String> email; java.util.List<String> getEmail() { return email; } }
        @RestController class C {
            private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(C.class);
            @PostMapping("/x") void x(@RequestBody Req req) { for (String e : req.getEmail()) { log.info(e); } }
        }'''}
    assert ("email", ("email",), "log", "C.x") in _flows(_scan(files))


# The first five scenarios written as idiomatic Kotlin: the same flows, found through kotlin_bridge.
KOTLIN_SCENARIOS = [
    Scenario(
        name="kotlin_direct_param_to_log",
        files={"pom.xml": POM, "src/main/kotlin/truth/SearchController.kt": """
            package truth
            import org.springframework.web.bind.annotation.*
            import org.slf4j.LoggerFactory
            @RestController
            class SearchController {
                private val log = LoggerFactory.getLogger(SearchController::class.java)
                @GetMapping("/search")
                fun search(@RequestParam email: String, @RequestParam query: String): String {
                    log.info("searching for {}", email)
                    return query
                }
            }
        """},
        expected_flows={("email", ("email",), "log", "SearchController.search")},
        expected_absent={("query", ("email",), "log", "SearchController.search")},
    ),
    Scenario(
        name="kotlin_multihop_to_database",
        files={"pom.xml": POM, "src/main/kotlin/truth/Reg.kt": """
            package truth
            import org.springframework.web.bind.annotation.*
            import org.springframework.data.jpa.repository.JpaRepository
            data class RegRequest(val email: String, val plan: String)
            @RestController
            class RegController(private val service: RegService) {
                @PostMapping("/register")
                fun register(@RequestBody req: RegRequest): String {
                    val mail = req.email
                    service.save(mail)
                    return "ok"
                }
            }
            class RegService(private val repo: UserRepo) {
                fun save(email: String) = repo.save(User(email = email))
            }
            interface UserRepo : JpaRepository<User, Long>
            @jakarta.persistence.Entity
            class User(var email: String? = null)
        """},
        expected_flows={("email", ("email",), "database", "RegService.save")},
        expected_absent={("plan", ("email",), "database", "RegService.save")},
    ),
    Scenario(
        name="kotlin_response_sink",
        files={"pom.xml": POM, "src/main/kotlin/truth/Profile.kt": """
            package truth
            import org.springframework.web.bind.annotation.*
            data class ProfileDto(val phoneNumber: String?, val nickname: String?)
            @RestController
            class ProfileController {
                @PostMapping("/profile")
                fun update(@RequestBody dto: ProfileDto): ProfileDto = dto
            }
        """},
        expected_flows={("phoneNumber", ("phone",), "response", "ProfileController.update")},
        expected_absent={("nickname", ("phone",), "response", "ProfileController.update")},
    ),
    Scenario(
        name="kotlin_request_bag_source",
        files={"pom.xml": POM, "src/main/kotlin/truth/LegacyController.kt": """
            package truth
            import org.springframework.web.bind.annotation.*
            import org.slf4j.LoggerFactory
            import javax.servlet.http.HttpServletRequest
            @RestController
            class LegacyController {
                private val log = LoggerFactory.getLogger(LegacyController::class.java)
                @PostMapping("/legacy")
                fun legacy(request: HttpServletRequest): String {
                    request.getParameter("email")?.let { log.info("email {}", it) }
                    log.info("action ${request.getParameter("action")}")
                    return ""
                }
            }
        """},
        expected_flows={("email", ("email",), "log", "LegacyController.legacy")},
        expected_absent={("action", ("email",), "log", "LegacyController.legacy")},
    ),
    Scenario(
        name="kotlin_non_person_precision",
        files={"pom.xml": POM, "src/main/kotlin/truth/Item.kt": """
            package truth
            import org.springframework.web.bind.annotation.*
            import org.slf4j.LoggerFactory
            data class ItemRequest(val name: String, val email: String, val sku: String)
            @RestController
            class ItemController {
                private val log = LoggerFactory.getLogger(ItemController::class.java)
                @PostMapping("/items")
                fun create(@RequestBody req: ItemRequest): String {
                    with(req) { log.info("item {} by {}", name, email) }
                    log.info("sku {}", req.sku)
                    return "ok"
                }
            }
        """},
        expected_flows={("email", ("email",), "log", "ItemController.create")},
        expected_absent={
            ("name", ("name",), "log", "ItemController.create"),
            ("sku", ("email",), "log", "ItemController.create"),
        },
    ),
]


@pytest.mark.parametrize("scenario", KOTLIN_SCENARIOS, ids=lambda scenario: scenario.name)
def test_kotlin_scenarios_find_the_same_flows(scenario):
    m = measure_scenario(scenario)
    assert m.false_negatives == 0, m.details
    assert m.false_positives == 0, m.details


# Harder Kotlin: coroutines, destructuring, launch, an object-expression callback and a data class constructor.
_K_HEAD = """
    package truth
    import org.springframework.web.bind.annotation.*
    import org.slf4j.LoggerFactory
    import org.springframework.data.jpa.repository.JpaRepository
    import kotlinx.coroutines.*
    data class SignUp(val email: String, val plan: String)
    @jakarta.persistence.Entity
    data class Account(var email: String? = null, var plan: String? = null)
    interface AccountRepo : JpaRepository<Account, Long>
"""
KOTLIN_HARD_SCENARIOS = [
    Scenario(
        name="kotlin_suspend_service_log",
        files={"pom.xml": POM, "src/main/kotlin/truth/A.kt": _K_HEAD + """
            class Audit {
                private val log = LoggerFactory.getLogger(Audit::class.java)
                suspend fun note(email: String, plan: String) = withContext(Dispatchers.IO) { log.info("signup {}", email) }
            }
            @RestController
            class SignUpController(private val audit: Audit) {
                @PostMapping("/signup")
                suspend fun signUp(@RequestBody req: SignUp): String {
                    audit.note(req.email, req.plan)
                    return "ok"
                }
            }
        """},
        expected_flows={("email", ("email",), "log", "Audit.note")},
        expected_absent={("plan", ("email",), "log", "Audit.note")},
    ),
    Scenario(
        name="kotlin_destructuring_to_database",
        files={"pom.xml": POM, "src/main/kotlin/truth/A.kt": _K_HEAD + """
            @RestController
            class SignUpController(private val repo: AccountRepo) {
                @PostMapping("/signup")
                fun signUp(@RequestBody req: SignUp): String {
                    val (email, _) = req
                    repo.save(Account(email = email))
                    return "ok"
                }
            }
        """},
        expected_flows={("email", ("email",), "database", "SignUpController.signUp")},
        expected_absent={("plan", ("email",), "database", "SignUpController.signUp")},
    ),
    Scenario(
        name="kotlin_launch_log",
        files={"pom.xml": POM, "src/main/kotlin/truth/A.kt": _K_HEAD + """
            @RestController
            class SignUpController(private val scope: CoroutineScope) {
                private val log = LoggerFactory.getLogger(SignUpController::class.java)
                @PostMapping("/signup")
                fun signUp(@RequestBody req: SignUp): String {
                    scope.launch { log.info("welcome {}", req.email) }
                    return req.plan
                }
            }
        """},
        expected_flows={("email", ("email",), "log", "SignUpController.signUp")},
        expected_absent={("plan", ("email",), "log", "SignUpController.signUp")},
    ),
    Scenario(
        name="kotlin_object_expression_callback",
        files={"pom.xml": POM, "src/main/kotlin/truth/A.kt": _K_HEAD + """
            interface Done { fun done() }
            class Mailer { fun later(done: Done) = done.done() }
            @RestController
            class SignUpController(private val mailer: Mailer) {
                private val log = LoggerFactory.getLogger(SignUpController::class.java)
                @PostMapping("/signup")
                fun signUp(@RequestBody req: SignUp): String {
                    mailer.later(object : Done { override fun done() { log.info("sent {}", req.email) } })
                    return "ok"
                }
            }
        """},
        expected_flows={("email", ("email",), "log", "SignUpController.signUp")},
        expected_absent={("plan", ("email",), "log", "SignUpController.signUp")},
    ),
    Scenario(
        name="kotlin_data_class_constructor_to_database",
        files={"pom.xml": POM, "src/main/kotlin/truth/A.kt": _K_HEAD + """
            @RestController
            class SignUpController(private val repo: AccountRepo) {
                @PostMapping("/signup")
                fun signUp(@RequestBody req: SignUp): Account = repo.save(Account(email = req.email, plan = req.plan))
            }
        """},
        expected_flows={("email", ("email",), "database", "SignUpController.signUp")},
        expected_absent={("plan", ("email",), "database", "SignUpController.signUp")},
    ),
]


@pytest.mark.parametrize("scenario", KOTLIN_HARD_SCENARIOS, ids=lambda scenario: scenario.name)
def test_harder_kotlin_scenarios_find_the_flows(scenario):
    m = measure_scenario(scenario)
    assert m.false_negatives == 0, m.details
    assert m.false_positives == 0, m.details


# Harder Java: Optional chains, streams over request lists, application events, WebClient and Lombok builders.
_J_HEAD = """
    package truth;
    import java.util.*;
    import org.slf4j.*;
    import org.springframework.web.bind.annotation.*;
    import org.springframework.data.jpa.repository.JpaRepository;
"""
_J_ACCOUNT = {
    "src/main/java/truth/Account.java": """
        package truth;
        @jakarta.persistence.Entity
        @lombok.Builder
        public class Account {
            @jakarta.persistence.Id Long id;
            String email;
            String plan;
            public void setEmail(String email) { this.email = email; }
        }
    """,
    "src/main/java/truth/AccountRepo.java": """
        package truth;
        public interface AccountRepo extends org.springframework.data.jpa.repository.JpaRepository<Account, Long> {}
    """,
    "src/main/java/truth/SignUp.java": """
        package truth;
        public record SignUp(String email, String plan, java.util.List<Contact> contacts) {}
    """,
    "src/main/java/truth/Contact.java": """
        package truth;
        public record Contact(String email, String label) {}
    """,
}
JAVA_HARD_SCENARIOS = [
    Scenario(
        name="java_optional_then_repository_save",
        files={"pom.xml": POM, **_J_ACCOUNT, "src/main/java/truth/C.java": _J_HEAD + """
            @RestController
            public class C {
                private final AccountRepo repo;
                C(AccountRepo repo) { this.repo = repo; }
                @PutMapping("/accounts/{id}")
                public String update(@PathVariable Long id, @RequestBody SignUp req) {
                    repo.findById(id).ifPresent(account -> {
                        account.setEmail(Optional.ofNullable(req.email()).map(String::trim).orElse(""));
                        repo.save(account);
                    });
                    return req.plan();
                }
            }
        """},
        expected_flows={("email", ("email",), "database", "C.update")},
        expected_absent={("plan", ("email",), "database", "C.update")},
    ),
    Scenario(
        name="java_request_list_stream_to_log",
        files={"pom.xml": POM, **_J_ACCOUNT, "src/main/java/truth/C.java": _J_HEAD + """
            @RestController
            public class C {
                private static final Logger log = LoggerFactory.getLogger(C.class);
                @PostMapping("/invite")
                public int invite(@RequestBody SignUp req) {
                    req.contacts().stream().map(Contact::email).filter(e -> !e.isBlank()).forEach(log::info);
                    return req.contacts().size();
                }
            }
        """},
        expected_flows={("contacts.email", ("email",), "log", "C.invite")},
        expected_absent={("plan", ("email",), "log", "C.invite")},
    ),
    Scenario(
        name="java_event_to_listener_log",
        files={"pom.xml": POM, **_J_ACCOUNT, "src/main/java/truth/C.java": _J_HEAD + """
            record SignedUp(String email) {}
            @org.springframework.stereotype.Component
            class Welcome {
                private static final Logger log = LoggerFactory.getLogger(Welcome.class);
                @org.springframework.context.event.EventListener
                public void on(SignedUp event) { log.info("welcome {}", event.email()); }
            }
            @RestController
            public class C {
                private final org.springframework.context.ApplicationEventPublisher events;
                C(org.springframework.context.ApplicationEventPublisher events) { this.events = events; }
                @PostMapping("/signup")
                public String signUp(@RequestBody SignUp req) {
                    events.publishEvent(new SignedUp(req.email()));
                    return "ok";
                }
            }
        """},
        expected_flows={("email", ("email",), "log", "Welcome.on")},
        expected_absent={("plan", ("email",), "log", "Welcome.on")},
    ),
    Scenario(
        name="java_webclient_post",
        files={"pom.xml": POM, **_J_ACCOUNT, "src/main/java/truth/C.java": _J_HEAD + """
            import org.springframework.web.reactive.function.client.WebClient;
            @RestController
            public class C {
                private final WebClient client = WebClient.create("http://crm.internal");
                @PostMapping("/signup")
                public String signUp(@RequestBody SignUp req) {
                    client.post().uri("/leads").bodyValue(Map.of("email", req.email())).retrieve()
                          .bodyToMono(String.class).block();
                    return "ok";
                }
            }
        """},
        expected_flows={("email", ("email",), "http", "C.signUp")},
        expected_absent={("plan", ("email",), "http", "C.signUp")},
    ),
    Scenario(
        name="java_lombok_builder_to_save",
        files={"pom.xml": POM, **_J_ACCOUNT, "src/main/java/truth/C.java": _J_HEAD + """
            @RestController
            public class C {
                private final AccountRepo repo;
                C(AccountRepo repo) { this.repo = repo; }
                @PostMapping("/signup")
                public Long signUp(@RequestBody SignUp req) {
                    Account account = Account.builder().email(req.email().toLowerCase()).plan(req.plan()).build();
                    return repo.save(account).id;
                }
            }
        """},
        expected_flows={("email", ("email",), "database", "C.signUp")},
        expected_absent={("plan", ("email",), "database", "C.signUp")},
    ),
]


@pytest.mark.parametrize("scenario", JAVA_HARD_SCENARIOS, ids=lambda scenario: scenario.name)
def test_harder_java_scenarios_find_the_flows(scenario):
    m = measure_scenario(scenario)
    assert m.false_negatives == 0, m.details
    assert m.false_positives == 0, m.details


# Harder Java, code around the handler: filters, exception handlers and an encoder overwrite.
_X_HEAD = _J_HEAD + """
    import jakarta.servlet.*;
    import jakarta.servlet.http.*;
"""
_X_REPO = {
    "src/main/java/truth/Member.java": """
        package truth;
        @jakarta.persistence.Entity
        public class Member {
            @jakarta.persistence.Id Long id;
            private String email;
            private String password;
            public Member(String email, String password) { this.email = email; this.password = password; }
            public void setPassword(String password) { this.password = password; }
        }
    """,
    "src/main/java/truth/MemberRepo.java": """
        package truth;
        public interface MemberRepo extends org.springframework.data.jpa.repository.JpaRepository<Member, Long> {}
    """,
    "src/main/java/truth/Join.java": "package truth;\npublic record Join(String email, String password) {}\n",
}
_X_CONTROLLER = """
    @RestController
    public class C {
        private final MemberRepo repo;
        private final org.springframework.security.crypto.password.PasswordEncoder encoder;
        C(MemberRepo repo, org.springframework.security.crypto.password.PasswordEncoder encoder) {
            this.repo = repo; this.encoder = encoder; }
        @PostMapping("/join")
        public String join(@RequestBody Join req) { BODY }
    }
"""
_X_ADVICE = """
    @RestControllerAdvice
    class Errors {
        private static final Logger log = LoggerFactory.getLogger(Errors.class);
        @ExceptionHandler(RuntimeException.class)
        public String failed(RuntimeException e) { log.warn("failed: {}", e.getMessage()); return "error"; }
    }
"""


def _x(body: str, extra: str = "") -> dict:
    return {"pom.xml": POM, **_X_REPO, "src/main/java/truth/C.java": _X_HEAD + extra + _X_CONTROLLER.replace("BODY", body)}


JAVA_AROUND_CASES = {
    # a JWT filter reads only the Authorization header: no reason, the API is complete
    "jwt_filter_needs_no_reason": (_x("return req.email().isBlank() ? \"no\" : \"ok\";", """
        class JwtFilter extends org.springframework.web.filter.OncePerRequestFilter {
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                    throws ServletException, java.io.IOException {
                String header = request.getHeader("Authorization");
                if (header != null && header.startsWith("Bearer ") && !request.getRequestURI().startsWith("/public")) {
                    var auth = new org.springframework.security.authentication.UsernamePasswordAuthenticationToken(
                        header.substring(7), null, java.util.List.of());
                    auth.setDetails(new org.springframework.security.web.authentication.WebAuthenticationDetailsSource()
                        .buildDetails(request));
                    org.springframework.security.core.context.SecurityContextHolder.getContext().setAuthentication(auth);
                }
                chain.doFilter(request, response);
            }
        }
    """), "complete", set(), set()),
    # a logging filter logs the whole body: each API's personal body fields reach the log
    "logging_filter_logs_the_body": (_x("return \"ok\";", """
        class BodyLog extends org.springframework.web.filter.OncePerRequestFilter {
            private static final Logger log = LoggerFactory.getLogger(BodyLog.class);
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                    throws ServletException, java.io.IOException {
                var wrapped = new org.springframework.web.util.ContentCachingRequestWrapper(request);
                chain.doFilter(wrapped, response);
                log.info("body {}", new String(wrapped.getContentAsByteArray(), java.nio.charset.StandardCharsets.UTF_8));
            }
        }
    """), "complete", {("email", ("email",), "log", "BodyLog.doFilterInternal")}, set()),
    # an advice that logs the message, and a database write of the email on the path: a finding through the advice
    "advice_logs_message_after_email_write": (_x("repo.save(new Member(req.email(), \"-\")); return \"ok\";", _X_ADVICE),
                                              "complete", {("email", ("email",), "log", "Errors.failed")}, set()),
    # the same advice, nothing personal on the path can raise: complete, no finding
    "advice_without_personal_path": (_x("return req.email().length() > 3 ? \"ok\" : \"short\";", _X_ADVICE),
                                     "complete", set(), {("email", ("email",), "log", "Errors.failed")}),
    # the raw password is overwritten by its hash before the save: no password finding
    "encoder_overwrite": (_x("Member m = new Member(req.email(), req.password()); "
                             "m.setPassword(encoder.encode(req.password())); repo.save(m); return \"ok\";"),
                          "complete", {("email", ("email",), "database", "C.join")},
                          {("password", ("password",), "database", "C.join")}),
}


@pytest.mark.parametrize("name", JAVA_AROUND_CASES)
def test_harder_java_code_around_the_handler(name):
    files, status, present, absent = JAVA_AROUND_CASES[name]
    artifacts = _scan(files)
    flows, taint = _flows(artifacts), _taint(artifacts, "/join")
    assert present <= flows and not absent & flows, flows
    assert taint["status"] == status, taint
