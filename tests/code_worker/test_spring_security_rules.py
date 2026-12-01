"""Spring Security URL rules decide each API's authentication the way Spring evaluates them: first match wins."""

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts
from sade_code_worker.scan.spring_boot.security_rules import path_matches

CONTROLLER = """package shop;
@RestController class ShopController {
  @GetMapping("/public/info") String info() { return ""; }
  @GetMapping("/orders") String orders() { return ""; }
  @PostMapping("/orders") String order() { return ""; }
  @GetMapping("/users/{id}") String user() { return ""; }
  @GetMapping("/users/me") String me() { return ""; }
  @GetMapping("/internal/stats") String stats() { return ""; }
  @PreAuthorize("hasRole('ADMIN')") @GetMapping("/public/admin") String admin() { return ""; }
}
"""


def _auth(security: str | None, controller: str = CONTROLLER) -> dict[tuple[str, str], str | None]:
    files = {"src/main/java/shop/ShopController.java": controller,
             "src/main/java/shop/ShopApplication.java": "package shop; @SpringBootApplication class ShopApplication {}"}
    if security is not None:
        files["src/main/java/shop/SecurityConfig.java"] = "package shop;\n" + security
    artifacts = scan_snapshot(SourceSnapshot("example/shop", "https://github.com/example/shop", "a" * 40, None, files),
                              "security-rules")
    validate_artifacts(artifacts)
    return {(api["method"], api["path"]): (api["code"].get("auth_evidence") or {}).get("mode")
            for api in artifacts["code_inventory.json"]["apis"]}


LAMBDA_CHAIN = """
@Configuration class SecurityConfig {
  private static final String[] OPEN = {"/public/**", "/users/me"};
  @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
    http.csrf(c -> c.disable())
        .authorizeHttpRequests(auth -> auth
            .requestMatchers(OPEN).permitAll()
            .requestMatchers(HttpMethod.POST, "/orders").hasRole("ADMIN")
            .anyRequest().authenticated());
    return http.build();
  }
}
"""


def test_first_matching_rule_decides_each_api():
    auth = _auth(LAMBDA_CHAIN)
    assert auth[("GET", "/public/info")] == "anonymous"
    assert auth[("GET", "/users/me")] == "anonymous"
    assert auth[("POST", "/orders")] == "required"
    assert auth[("GET", "/orders")] == "required"            # falls to anyRequest().authenticated()
    assert auth[("GET", "/users/{id}")] == "required"        # a path variable does not match the literal /users/me


def test_method_security_annotation_wins_over_an_open_path():
    assert _auth(LAMBDA_CHAIN)[("GET", "/public/admin")] == "required"


def test_unreadable_rule_stops_the_decision_for_later_rules():
    auth = _auth("""
@Configuration class SecurityConfig {
  @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(auth -> auth
        .requestMatchers("/public/**").permitAll()
        .requestMatchers("/internal/**").hasIpAddress("10.0.0.0/8")
        .anyRequest().permitAll()).build();
  }
}
""")
    assert auth[("GET", "/public/info")] == "anonymous"     # decided before the unread rule
    assert auth[("GET", "/internal/stats")] is None          # hasIpAddress is not read: no claim
    assert auth[("GET", "/orders")] is None                  # anyRequest comes after the unread rule


def test_no_security_configuration_makes_no_claim():
    assert set(_auth(None).values()) == {None, "required"}   # only @PreAuthorize gives a mode


def test_web_ignoring_and_legacy_adapter():
    auth = _auth("""
@Configuration class SecurityConfig extends WebSecurityConfigurerAdapter {
  @Override public void configure(WebSecurity web) { web.ignoring().antMatchers("/public/**"); }
  @Override protected void configure(HttpSecurity http) throws Exception {
    http.authorizeRequests().antMatchers("/users/**").authenticated().anyRequest().permitAll();
  }
}
""")
    assert auth[("GET", "/public/info")] == "anonymous"
    assert auth[("GET", "/users/{id}")] == "required"
    assert auth[("GET", "/orders")] == "anonymous"


def test_webflux_chain_with_path_matchers():
    auth = _auth("""
@Configuration class SecurityConfig {
  @Bean SecurityWebFilterChain chain(ServerHttpSecurity http) {
    return http.authorizeExchange(ex -> ex.pathMatchers(HttpMethod.GET, "/orders").permitAll()
        .anyExchange().authenticated()).build();
  }
}
""")
    assert auth[("GET", "/orders")] == "anonymous"
    assert auth[("POST", "/orders")] == "required"


def test_ordered_chains_choose_by_security_matcher():
    auth = _auth("""
@Configuration class SecurityConfig {
  @Bean @Order(1) SecurityFilterChain internal(HttpSecurity http) throws Exception {
    return http.securityMatcher("/internal/**").authorizeHttpRequests(a -> a.anyRequest().permitAll()).build();
  }
  @Bean @Order(2) SecurityFilterChain rest(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build();
  }
}
""")
    assert auth[("GET", "/internal/stats")] == "anonymous"
    assert auth[("GET", "/orders")] == "required"


def test_two_unordered_catch_all_chains_are_not_guessed():
    auth = _auth("""
@Configuration class SecurityConfig {
  @Bean SecurityFilterChain a(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(x -> x.anyRequest().permitAll()).build();
  }
  @Bean SecurityFilterChain b(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(x -> x.anyRequest().authenticated()).build();
  }
}
""")
    assert auth[("GET", "/orders")] is None


@pytest.mark.parametrize(("pattern", "path", "expected"), [
    ("/api/**", "/api", True), ("/api/**", "/api/a/b", True), ("/api/*", "/api/a/b", False),
    ("/users/{id}", "/users/{userId}", True), ("/users/me", "/users/{id}", False), ("/users/*", "/users/{id}", True),
    ("/files/*.png", "/files/a.png", True), ("/v?/x", "/v1/x", True), ("/{*rest}", "/a/b", True),
])
def test_path_patterns(pattern, path, expected):
    assert path_matches(pattern, path) is expected


def test_any_method_handler_split_by_a_method_rule_is_not_claimed():
    auth = _auth("""
@Configuration class SecurityConfig {
  @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(a -> a.requestMatchers(HttpMethod.GET, "/ping").permitAll()
        .anyRequest().authenticated()).build();
  }
}
""", controller="""package shop;
@RestController class ShopController { @RequestMapping("/ping") String ping() { return ""; } }
""")
    assert auth == {("*", "/ping"): None}
