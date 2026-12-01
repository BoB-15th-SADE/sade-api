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


def _find_status(extra):
    """/find logs a @RequestParam email and is complete on its own; `extra` adds classes beside it."""
    found = scan({**SIGNUP, **extra})
    return next(api["code"]["privacy_taint"] for api in found["code_inventory.json"]["apis"] if api["path"] == "/find")


def test_code_around_every_handler_keeps_the_result_partial():
    assert _find_status({})["status"] == "complete"
    cases = {
        "filter_not_traced": """
            package demo;
            import org.springframework.web.filter.OncePerRequestFilter;
            public class AuditFilter extends OncePerRequestFilter { protected void doFilterInternal(HttpServletRequest q, HttpServletResponse r, FilterChain c) { lib.Audit.send(q.getParameter("email")); } }
            """,
        "interceptor_not_traced": """
            package demo;
            import org.springframework.web.servlet.*;
            public class AuditInterceptor implements HandlerInterceptor { public boolean preHandle(HttpServletRequest q, HttpServletResponse r, Object h) { lib.Audit.send(q.getParameter("email")); return true; } }
            """,
        "aspect_not_traced": """
            package demo;
            @org.aspectj.lang.annotation.Aspect
            public class Audit { }
            """,
        "body_advice_not_traced": """
            package demo;
            public class Wrap implements org.springframework.web.servlet.mvc.method.annotation.ResponseBodyAdvice<Object> { }
            """,
        "exception_handler_not_traced": """
            package demo;
            @org.springframework.web.bind.annotation.RestControllerAdvice
            public class Errors {
                @org.springframework.web.bind.annotation.ExceptionHandler(RuntimeException.class)
                String failed(RuntimeException e, HttpServletRequest q) { return lib.Text.of(q); }
            }
            """,
        "request_logger_not_traced": """
            package demo;
            public class Config {
                @org.springframework.context.annotation.Bean
                Object logging() { return new org.springframework.web.filter.CommonsRequestLoggingFilter(); }
            }
            """,
    }
    for reason, source in cases.items():
        got = _find_status({"src/main/java/demo/Extra.java": source})
        assert (got["status"], got["unresolved"]) == ("partial", [reason]), reason
    # a class merely named like one is not one: types decide, not names
    got = _find_status({"src/main/java/demo/Extra.java": "package demo;\npublic class LoggingFilter { }\n"})
    assert got["status"] == "complete"


def _scoped_reasons(extra):
    """unresolved of /signup (demo.UserController) and /admin/find (demo.admin.AdminController), `extra` beside them."""
    found = scan({**SIGNUP, "src/main/java/demo/admin/AdminController.java": """
        package demo.admin;
        import org.springframework.web.bind.annotation.*;
        @RestController
        public class AdminController {
            @GetMapping("/admin/find")
            public String find(@RequestParam String email) { return ""; }
        }
        """, **extra})
    return {api["path"]: set(api["code"]["privacy_taint"]["unresolved"]) for api in found["code_inventory.json"]["apis"]
            if api["path"] in ("/signup", "/admin/find")}


def test_aspects_and_controller_advice_apply_only_to_the_controllers_they_select():
    got = _scoped_reasons({"src/main/java/demo/Extra.java": """
        package demo;
        import org.aspectj.lang.annotation.*;
        @Aspect
        public class AdminAudit {
            @Pointcut("within(demo.admin..*)") void admin() { }
            @Around("admin() && args(email)") Object audit(org.aspectj.lang.ProceedingJoinPoint p, String email) { return null; }
        }
        """, "src/main/java/demo/Errors.java": """
        package demo;
        import org.springframework.web.bind.annotation.*;
        @RestControllerAdvice(assignableTypes = demo.admin.AdminController.class)
        public class Errors {
            @ExceptionHandler(RuntimeException.class) String failed(RuntimeException e, HttpServletRequest q) { return lib.Text.of(q); }
        }
        """})
    assert {"aspect_not_traced", "exception_handler_not_traced"} <= got["/admin/find"]
    assert not {"aspect_not_traced", "exception_handler_not_traced"} & got["/signup"]
    # a pointcut or selector the scan cannot read keeps every API partial, as before
    got = _scoped_reasons({"src/main/java/demo/Extra.java": """
        package demo;
        @org.aspectj.lang.annotation.Aspect
        public class Timing {
            @org.aspectj.lang.annotation.Around("cflow(execution(* *(..)))") Object time(Object p) { return null; }
        }
        """, "src/main/java/demo/Errors.java": """
        package demo;
        import org.springframework.web.bind.annotation.*;
        @RestControllerAdvice(basePackages = Packages.WEB)
        public class Errors {
            @ExceptionHandler(RuntimeException.class) String failed(RuntimeException e, HttpServletRequest q) { return lib.Text.of(q); }
        }
        """})
    assert {"aspect_not_traced", "exception_handler_not_traced"} <= got["/admin/find"] & got["/signup"]


def _aspect(pointcut):
    return {"src/main/java/demo/Extra.java": f"""
        package demo;
        @org.aspectj.lang.annotation.Aspect
        public class Audit {{
            @org.aspectj.lang.annotation.Before("{pointcut}") void audit() {{ }}
        }}
        """}


def test_pointcut_annotation_bean_and_negation_select_the_controllers():
    marked = {"src/main/java/demo/admin/AdminController.java": """
        package demo.admin;
        import org.springframework.web.bind.annotation.*;
        @RestController
        public class AdminController {
            @demo.Audited @GetMapping("/admin/find")
            public String find(@RequestParam String email) { return ""; }
        }
        """}
    for pointcut in ("@annotation(demo.Audited)", "bean(adminController)", "@within(org.springframework.web.bind."
                     "annotation.RestController) && !within(demo.UserController)"):
        got = _scoped_reasons({**_aspect(pointcut), **(marked if "Audited" in pointcut else {})})
        assert "aspect_not_traced" in got["/admin/find"] and "aspect_not_traced" not in got["/signup"], pointcut


_FILTER = """
    package demo;
    ANNOTATION
    public class AuditFilter extends org.springframework.web.filter.OncePerRequestFilter { protected void doFilterInternal(HttpServletRequest q, HttpServletResponse r, FilterChain c) { lib.Audit.send(q.getParameter("email")); } }
    """


def test_servlet_filter_url_patterns_select_the_apis():
    got = _scoped_reasons({"src/main/java/demo/AuditFilter.java": _FILTER.replace(
        "ANNOTATION", '@javax.servlet.annotation.WebFilter(urlPatterns = {"/admin/*"})')})
    assert "filter_not_traced" in got["/admin/find"] and "filter_not_traced" not in got["/signup"]
    got = _scoped_reasons({"src/main/java/demo/AuditFilter.java": _FILTER.replace("ANNOTATION", ""),
                           "src/main/java/demo/Filters.java": """
        package demo;
        import org.springframework.boot.web.servlet.FilterRegistrationBean;
        public class Filters {
            @org.springframework.context.annotation.Bean
            FilterRegistrationBean<AuditFilter> audit() {
                FilterRegistrationBean<AuditFilter> bean = new FilterRegistrationBean<>(new AuditFilter());
                bean.addUrlPatterns("/signup");
                return bean;
            }
        }
        """})
    assert "filter_not_traced" not in got["/admin/find"] and "filter_not_traced" in got["/signup"]
    # a @Component filter without patterns runs for every path
    got = _scoped_reasons({"src/main/java/demo/AuditFilter.java": _FILTER.replace(
        "ANNOTATION", "@org.springframework.stereotype.Component")})
    assert "filter_not_traced" in got["/admin/find"] & got["/signup"]


def _interceptor(chain):
    return {"src/main/java/demo/AuditInterceptor.java": """
        package demo;
        public class AuditInterceptor implements org.springframework.web.servlet.HandlerInterceptor { public boolean preHandle(HttpServletRequest q, HttpServletResponse r, Object h) { lib.Audit.send(q.getParameter("email")); return true; } }
        """, "src/main/java/demo/WebConfig.java": f"""
        package demo;
        import org.springframework.web.servlet.config.annotation.*;
        public class WebConfig implements WebMvcConfigurer {{
            static final String[] PATHS = {{"/admin/**"}};
            public void addInterceptors(InterceptorRegistry registry) {{
                registry.addInterceptor(new AuditInterceptor()){chain};
            }}
        }}
        """}


def test_interceptor_path_patterns_select_the_apis():
    got = _scoped_reasons(_interceptor('.addPathPatterns("/admin/**")'))
    assert "interceptor_not_traced" in got["/admin/find"] and "interceptor_not_traced" not in got["/signup"]
    got = _scoped_reasons(_interceptor('.addPathPatterns("/**").excludePathPatterns("/admin/{name}")'))
    assert "interceptor_not_traced" in got["/signup"] and "interceptor_not_traced" not in got["/admin/find"]
    # patterns that are not literals: the scope is not known, every API keeps the reason
    got = _scoped_reasons(_interceptor(".addPathPatterns(PATHS)"))
    assert "interceptor_not_traced" in got["/admin/find"] & got["/signup"]


def test_jdk_digest_is_judged_one_way_and_get_bytes_keeps_the_value():
    found = scan({
        "pom.xml": "<project><artifactId>demo</artifactId></project>",
        "src/main/java/demo/HashController.java": """
            package demo;
            import java.security.MessageDigest;
            import java.nio.charset.StandardCharsets;
            import org.springframework.web.bind.annotation.*;
            @lombok.extern.slf4j.Slf4j
            @RestController
            public class HashController {
                @GetMapping("/hash")
                public String hash(@RequestParam String email) throws Exception {
                    MessageDigest md = MessageDigest.getInstance("SHA-256");
                    log.info("id {}", md.digest(email.getBytes(StandardCharsets.UTF_8)));
                    log.info("id {}", MessageDigest.getInstance("SHA-256").digest(email.getBytes()));
                    return "";
                }
                @GetMapping("/raw")
                public String raw(@RequestParam String email) {
                    log.info("raw {}", email.getBytes());
                    return "";
                }
                @GetMapping("/lib")
                public String lib(@RequestParam String email) {
                    log.info("id {}", org.apache.commons.codec.digest.DigestUtils.sha256Hex(email));
                    return "";
                }
            }
            """})
    by_path = {api["path"]: api["code"]["privacy_taint"] for api in found["code_inventory.json"]["apis"]}
    assert (by_path["/hash"]["status"], by_path["/hash"]["findings"]) == ("complete", [])
    assert [(f["source"]["field"], f["sink"]["kind"]) for f in by_path["/raw"]["findings"]] == [("email", "log")]
    # a library the scan does not read: not judged, partial
    assert (by_path["/lib"]["status"], by_path["/lib"]["unresolved"]) == ("partial", ["call_target_unresolved"])


def test_cipher_is_one_way_only_when_the_method_sets_it_up_to_encrypt():
    found = scan({
        "pom.xml": "<project><artifactId>demo</artifactId></project>",
        "src/main/java/demo/SealController.java": """
            package demo;
            import javax.crypto.Cipher;
            import org.springframework.web.bind.annotation.*;
            @lombok.extern.slf4j.Slf4j
            @RestController
            public class SealController {
                private Cipher shared;
                @GetMapping("/seal")
                public String seal(@RequestParam String email) throws Exception {
                    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                    c.init(Cipher.ENCRYPT_MODE, key());
                    log.info("sealed {}", c.doFinal(email.getBytes()));
                    return "";
                }
                @GetMapping("/open")
                public String open(@RequestParam String email) throws Exception {
                    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                    c.init(Cipher.DECRYPT_MODE, key());
                    log.info("opened {}", c.doFinal(email.getBytes()));
                    return "";
                }
                @GetMapping("/shared")
                public String reuse(@RequestParam String email) throws Exception {
                    log.info("x {}", shared.doFinal(email.getBytes()));
                    return "";
                }
                private java.security.Key key() { return null; }
            }
            """})
    by_path = {api["path"]: api["code"]["privacy_taint"] for api in found["code_inventory.json"]["apis"]}
    assert (by_path["/seal"]["status"], by_path["/seal"]["findings"]) == ("complete", [])
    assert by_path["/open"]["status"] == "partial"      # decrypt gives the value back: not judged one-way
    assert by_path["/shared"]["status"] == "partial"    # set up somewhere else: its mode is not known


def test_cipher_mode_is_read_per_cipher_variable():
    found = scan({
        "pom.xml": "<project><artifactId>demo</artifactId></project>",
        "src/main/java/demo/BothController.java": """
            package demo;
            import javax.crypto.Cipher;
            import org.springframework.web.bind.annotation.*;
            @lombok.extern.slf4j.Slf4j
            @RestController
            public class BothController {
                @GetMapping("/sealed") public String sealed(@RequestParam String email) throws Exception {
                    Cipher seal = Cipher.getInstance("AES/GCM/NoPadding");
                    Cipher open = Cipher.getInstance("AES/GCM/NoPadding");
                    seal.init(Cipher.ENCRYPT_MODE, key());
                    open.init(Cipher.DECRYPT_MODE, key());
                    log.info("sealed {}", seal.doFinal(email.getBytes()));
                    return "";
                }
                @GetMapping("/opened") public String opened(@RequestParam String email) throws Exception {
                    Cipher seal = Cipher.getInstance("AES/GCM/NoPadding");
                    Cipher open = Cipher.getInstance("AES/GCM/NoPadding");
                    seal.init(Cipher.ENCRYPT_MODE, key());
                    open.init(Cipher.DECRYPT_MODE, key());
                    log.info("opened {}", open.doFinal(email.getBytes()));
                    return "";
                }
                private java.security.Key key() { return null; }
            }
            """})
    by_path = {api["path"]: api["code"]["privacy_taint"] for api in found["code_inventory.json"]["apis"]}
    # the same method sets up a decrypting cipher too: the encrypting one is still judged by its own init
    assert (by_path["/sealed"]["status"], by_path["/sealed"]["findings"]) == ("complete", [])
    assert by_path["/opened"]["status"] == "partial"     # decrypt gives the value back: not judged one-way


def test_a_value_handed_to_a_sink_on_the_same_line_is_a_finding():
    """The sink is the call itself: request.getEmail() written inside save(...) on one line is not taken for it."""
    found = scan({
        **{path: text for path, text in SIGNUP.items() if not path.endswith(("UserController.java", "UserServiceImpl.java"))},
        "src/main/java/demo/UserController.java": """
            package demo;
            import org.springframework.web.bind.annotation.*;
            @RestController
            public class UserController {
                private final UserRepository repo;
                UserController(UserRepository repo) { this.repo = repo; }
                @PostMapping("/signup")
                public String signup(@RequestBody SignupRequest req) { repo.save(new User(req.getEmail(), req.getPhoneNumber())); return "ok"; }
            }
            """})
    taint = next(api for api in found["code_inventory.json"]["apis"] if api["path"] == "/signup")["code"]["privacy_taint"]
    kinds = {(f["source"]["field"], f["sink"]["kind"]) for f in taint["findings"]}
    assert ("email", "database") in kinds and ("phoneNumber", "database") in kinds


def test_jackson_serialisation_passes_every_member_on():
    found = scan({
        "pom.xml": "<project><artifactId>demo</artifactId></project>",
        "src/main/java/demo/JsonController.java": """
            package demo;
            import com.fasterxml.jackson.databind.ObjectMapper;
            import org.springframework.web.bind.annotation.*;
            @lombok.extern.slf4j.Slf4j
            @RestController
            public class JsonController {
                private final ObjectMapper mapper = new ObjectMapper();
                private final Mapper own = new Mapper();
                @PostMapping("/json")
                public String json(@RequestBody SignupRequest body) throws Exception {
                    log.info("body {}", mapper.writeValueAsString(body));
                    return "";
                }
                @PostMapping("/own")
                public String own(@RequestBody SignupRequest body) {
                    log.info("body {}", own.writeValueAsString(body));
                    return "";
                }
            }
            class Mapper { native String writeValueAsString(Object o); }
            class SignupRequest { public String email; public String nickname; }
            """})
    by_path = {api["path"]: api["code"]["privacy_taint"] for api in found["code_inventory.json"]["apis"]}
    assert (by_path["/json"]["status"], [(f["source"]["field"], f["sink"]["kind"]) for f in by_path["/json"]["findings"]]) \
        == ("complete", [("email", "log")])
    # a class of the scan with the same method name is not Jackson: not judged by the name
    assert by_path["/own"]["status"] == "partial"
