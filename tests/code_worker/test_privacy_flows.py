"""Call graph and privacy flows (sensitive request data -> log / database / outbound HTTP) in code_flow.json."""
import textwrap

from sade_code_worker.analysis.sensitive.pipeline import analyze as classify
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.spring_boot.privacy_flows import person_type

SIGNUP = {
    "pom.xml": "<project><artifactId>demo</artifactId></project>",
    "src/main/java/demo/SignupRequest.java": """
        package demo;
        public class SignupRequest {
            private String email; private String phoneNumber; private String nickname;
            public String getEmail() { return email; } public String getPhoneNumber() { return phoneNumber; }
            public String getNickname() { return nickname; }
        }
        """,
    "src/main/java/demo/UserController.java": """
        package demo;
        import org.springframework.web.bind.annotation.*;
        import org.slf4j.*;
        @RestController
        public class UserController {
            private static final Logger log = LoggerFactory.getLogger(UserController.class);
            private final UserService userService;
            UserController(UserService userService) { this.userService = userService; }
            @PostMapping("/signup")
            public String signup(@RequestBody SignupRequest req) {
                log.info("nickname {}", req.getNickname());
                String mail = req.getEmail();
                userService.register(mail, req.getPhoneNumber());
                return "ok";
            }
            @GetMapping("/find")
            public String find(@RequestParam String email) { log.debug("find " + email); return ""; }
            @PostMapping("/legacy")
            public String legacy(javax.servlet.http.HttpServletRequest request) {
                log.info("legacy {}", request.getParameter("email"));
                log.info("plan {}", request.getParameter("plan"));
                return "";
            }
        }
        """,
    "src/main/java/demo/UserService.java": "package demo;\npublic interface UserService { void register(String email, String phone); }\n",
    "src/main/java/demo/UserServiceImpl.java": """
        package demo;
        import org.slf4j.*;
        public class UserServiceImpl implements UserService {
            private static final Logger logger = LoggerFactory.getLogger(UserServiceImpl.class);
            private final UserRepository repo;
            UserServiceImpl(UserRepository repo) { this.repo = repo; }
            public void register(String email, String phone) {
                logger.info("registering {}", email);
                repo.save(new User(email, phone));
            }
        }
        """,
    "src/main/java/demo/UserRepository.java":
        "package demo;\npublic interface UserRepository extends org.springframework.data.jpa.repository.JpaRepository<User, Long> {}\n",
    "src/main/java/demo/User.java": "package demo;\n@jakarta.persistence.Entity\npublic class User { Long id; String email; String phone; }\n",
}

PRECISION = {
    "pom.xml": "<project><artifactId>shop</artifactId></project>",
    "src/main/java/shop/ProductRequest.java": """
        package shop;
        public class ProductRequest {
            private String name; private String email;
            public String getName() { return name; } public String getEmail() { return email; }
        }
        """,
    "src/main/java/shop/ProductController.java": """
        package shop;
        import org.springframework.web.bind.annotation.*;
        import org.slf4j.*;
        @RestController
        public class ProductController {
            private static final Logger log = LoggerFactory.getLogger(ProductController.class);
            private final ProductRepository productRepository;
            ProductController(ProductRepository productRepository) { this.productRepository = productRepository; }
            @PostMapping("/products")
            public String create(@RequestBody ProductRequest req) {
                Product saved = productRepository.save(new Product(req.getName(), req.getEmail()));
                log.info("saved {}", saved.getId());
                log.info("product {}", req.getName());
                return "ok";
            }
        }
        """,
}


def scan(files, rules=None):
    snapshot = SourceSnapshot("acme/demo", "https://github.com/acme/demo", "a" * 40, None,
                              {path: textwrap.dedent(text) for path, text in files.items()})
    return scan_snapshot(snapshot, "scan-1", sensitive_rules=rules)


def flows(artifacts):
    return {(f["source"]["field"], tuple(f["source"]["types"]), f["sink"]["kind"], f["sink"]["function"])
            for f in artifacts["code_flow.json"]["privacy_flows"]["flows"]}


def test_privacy_flows_through_calls_and_request_data():
    artifacts = scan(SIGNUP)
    assert artifacts["code_flow.json"]["privacy_flows"]["status"] == "ran"
    assert flows(artifacts) == {("email", ("email",), "log", "UserServiceImpl.register"),
                                ("email", ("email",), "database", "UserServiceImpl.register"),
                                ("phoneNumber", ("phone",), "database", "UserServiceImpl.register"),
                                ("email", ("email",), "log", "UserController.find"),     # @RequestParam String email
                                ("email", ("email",), "log", "UserController.legacy")}   # request.getParameter("email")
    saved = next(f for f in artifacts["code_flow.json"]["privacy_flows"]["flows"]
                 if f["sink"]["kind"] == "database" and f["source"]["field"] == "email")
    assert saved["via"][0]["handler"] == "signup"             # the handler's call into the service
    assert saved["entry_api"] == {"service": "service", "method": "POST", "path": "/signup"}
    assert saved["sink"]["repository"] == "UserRepository" and saved["sink"]["call"] == "save"
    by_path = {api["path"]: api["code"]["privacy_taint"] for api in artifacts["code_inventory.json"]["apis"]}
    assert by_path["/find"]["status"] == "complete"
    assert by_path["/signup"]["status"] == "partial"            # new User(email, phone) is not read member by member


def test_call_graph_reaches_implementation():
    graph = scan(SIGNUP)["code_flow.json"]["call_graph"]
    name = {f["id"]: f["function"] for f in graph["functions"]}
    assert ("UserController.signup", "UserServiceImpl.register") in {(name[e["from"]], name[e["to"]]) for e in graph["edges"]}
    signup = next(f for f in graph["functions"] if f["function"] == "UserController.signup")
    assert signup["entry_apis"] == [{"service": "service", "method": "POST", "path": "/signup"}]


def test_entity_members_and_non_person_name():
    found = flows(scan(PRECISION))
    assert ("email", ("email",), "database", "ProductController.create") in found
    assert not any(kind == "log" for _, _, kind, _ in found)       # saved.getId() and a product name


def test_saved_rule_marks_a_field_sensitive():
    files = {**PRECISION, "src/main/java/shop/ProductController.java":
             PRECISION["src/main/java/shop/ProductController.java"].replace('req.getName());\n                return',
                                                                            'req.getName());\n                log.info("code {}", req.getMemberCode());\n                return')}
    files["src/main/java/shop/ProductRequest.java"] = files["src/main/java/shop/ProductRequest.java"].replace(
        "private String email;", "private String email; private String memberCode;")
    saved = {"custom_rules": [{"type_id": "rrn", "mode": "field", "names": ["memberCode"], "enabled": True}]}
    assert ("memberCode", ("rrn",), "log", "ProductController.create") in flows(scan(files, saved))
    assert not any(t == ("rrn",) for _, t, _, _ in flows(scan(files)))


def test_person_type_by_last_word():
    for owner in ("UserDto", "CreateCustomerRequest", "PetOwner", "user_profile", "Users"):
        assert person_type(owner), owner
    for owner in ("UserGroup", "AccountType", "MemberRole", "Product", None):
        assert not person_type(owner), owner


def test_flows_pass_the_sensitive_rule_contract():
    artifacts = scan(SIGNUP)
    bundle = {"inventory": artifacts["code_inventory.json"], "flow": artifacts["code_flow.json"],
              "openapi": {name.removeprefix("OpenAPI/").removesuffix(".json"): document
                          for name, document in artifacts.items() if name.startswith("OpenAPI/")}}
    report, _ = classify(bundle, {}, "2026-11-24T00:00:00+09:00")
    assert report["status"] in {"completed", "partial"}


def test_lombok_getters_and_logger_try_blocks_and_responses():
    found = scan({
        "pom.xml": "<project><artifactId>demo</artifactId></project>",
        "src/main/java/demo/ResetRequest.java": """
            package demo;
            @lombok.Data
            public class ResetRequest { private String email; private String token; }
            """,
        "src/main/java/demo/ResetController.java": """
            package demo;
            import org.springframework.web.bind.annotation.*;
            @lombok.extern.slf4j.Slf4j
            @RestController
            public class ResetController {
                @PostMapping("/reset")
                public ResetRequest reset(@RequestBody ResetRequest req) {
                    try {
                        send(req.getEmail());
                    } catch (RuntimeException e) {
                        log.warn("reset failed for {}", req.getEmail());
                    }
                    return req;
                }
                private void send(String to) { }
            }
            """})
    privacy = found["code_inventory.json"]["apis"][0]["code"]["privacy_taint"]
    assert {(f["source"]["field"], f["sink"]["kind"]) for f in privacy["findings"]} == {("email", "log"), ("email", "response")}
    assert privacy["status"] == "complete"
