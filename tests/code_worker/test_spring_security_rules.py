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


def _artifacts(security: str | None, controller: str = CONTROLLER, *, boot: str | None = None) -> dict:
    files = {"src/main/java/shop/ShopController.java": controller,
             "src/main/java/shop/ShopApplication.java": "package shop; @SpringBootApplication class ShopApplication {}"}
    if security is not None:
        files["src/main/java/shop/SecurityConfig.java"] = "package shop;\n" + security
    if boot:
        files["pom.xml"] = f"""<project><modelVersion>4.0.0</modelVersion><parent>
          <groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId>
          <version>{boot}</version></parent><artifactId>shop</artifactId></project>"""
    artifacts = scan_snapshot(SourceSnapshot("example/shop", "https://github.com/example/shop", "a" * 40, None, files),
                              "security-rules")
    validate_artifacts(artifacts)
    return artifacts


def _auth(security: str | None, controller: str = CONTROLLER, *,
          boot: str | None = None) -> dict[tuple[str, str], str | None]:
    artifacts = _artifacts(security, controller, boot=boot)
    return {(api["method"], api["path"]): (api["code"].get("auth_evidence") or {}).get("mode")
            for api in artifacts["code_inventory.json"]["apis"]}


LAMBDA_CHAIN = """
@Configuration @EnableMethodSecurity class SecurityConfig {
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
    # /users/me (permitAll) takes the {id} value "me": only part of the API's requests, so no mode is claimed
    assert auth[("GET", "/users/{id}")] is None


def test_method_security_annotation_wins_over_an_open_path():
    assert _auth(LAMBDA_CHAIN)[("GET", "/public/admin")] == "required"


@pytest.mark.parametrize("reactive", [False, True])
def test_openapi_exports_anonymous_jwt_and_roles_for_the_matching_requests(reactive):
    chain = LAMBDA_CHAIN.replace("return http.build();", "return http.oauth2ResourceServer(o -> o.jwt(withDefaults())).build();")
    if reactive:
        chain = (chain.replace("SecurityFilterChain", "SecurityWebFilterChain").replace("HttpSecurity", "ServerHttpSecurity")
                 .replace("authorizeHttpRequests", "authorizeExchange").replace("requestMatchers", "pathMatchers")
                 .replace("anyRequest", "anyExchange"))
    doc = next(doc for name, doc in _artifacts(chain).items() if name.startswith("OpenAPI/"))
    paths = doc["paths"]
    assert doc["components"]["securitySchemes"]["BearerAuth"] == {
        "type": "http", "scheme": "bearer", "bearerFormat": "JWT",
    }
    assert paths["/public/info"]["get"]["security"] == []
    assert paths["/orders"]["get"]["security"] == [{"BearerAuth": []}]
    assert "x-sade-required-roles" not in paths["/orders"]["get"]
    for path, method in (("/orders", "post"), ("/public/admin", "get")):
        assert paths[path][method]["security"] == [{"BearerAuth": []}]
        assert paths[path][method]["x-sade-required-roles"] == ["ADMIN"]
    assert "security" not in paths["/users/{id}"]["get"]
    assert any(issue["code"] == "SECURITY_UNRESOLVED" and issue["at"] == "/paths/~1users~1{id}/get"
               for issue in doc["x-sade"]["scan"]["issues"])


def test_openapi_uses_only_the_selected_chain_and_preserves_an_unknown_scheme():
    chain = """
    @Configuration class SecurityConfig {
        @Bean @Order(1) SecurityFilterChain internal(HttpSecurity http) throws Exception {
            return http.securityMatcher("/internal/**").authorizeHttpRequests(a -> a.anyRequest().authenticated())
                .httpBasic(Customizer.withDefaults()).build();
        }
        @Bean SecurityFilterChain remaining(HttpSecurity http) throws Exception {
            return http.authorizeHttpRequests(a -> a.requestMatchers("/public/**").denyAll().anyRequest().authenticated())
                .oauth2ResourceServer(this::configureResourceServer).build();
        }
    }
    """
    doc = next(doc for name, doc in _artifacts(chain).items() if name.startswith("OpenAPI/"))
    assert doc["components"]["securitySchemes"] == {"BasicAuth": {"type": "http", "scheme": "basic"}}
    assert doc["paths"]["/internal/stats"]["get"]["security"] == [{"BasicAuth": []}]
    operation = doc["paths"]["/orders"]["get"]
    assert operation["x-sade-authentication"] == "required" and "security" not in operation
    denied = doc["paths"]["/public/info"]["get"]
    assert denied["x-sade-authentication"] == "denied" and "security" not in denied
    assert any(issue["code"] == "SECURITY_UNRESOLVED" and issue["at"] == "/paths/~1orders/get"
               for issue in doc["x-sade"]["scan"]["issues"])


def test_openapi_leaves_a_callback_configurer_unconfirmed():
    chain = LAMBDA_CHAIN.replace("return http.build();", """
        configureLater(() -> http.oauth2ResourceServer(o -> o.jwt(withDefaults())));
        return http.build();
    """)
    doc = next(doc for name, doc in _artifacts(chain).items() if name.startswith("OpenAPI/"))
    operation = doc["paths"]["/orders"]["post"]
    assert "security" not in operation
    assert operation["x-sade-authentication"] == "required"
    assert operation["x-sade-required-roles"] == ["ADMIN"]


@pytest.mark.parametrize("customizer", ["AbstractHttpConfigurer::disable", "this::configureLogin", "c -> c.disable()"])
def test_openapi_leaves_opaque_or_disabled_oauth2_login_unconfirmed(customizer):
    chain = LAMBDA_CHAIN.replace("return http.build();", f"return http.oauth2Login({customizer}).build();")
    doc = next(doc for name, doc in _artifacts(chain).items() if name.startswith("OpenAPI/"))
    operation = doc["paths"]["/orders"]["post"]
    assert operation["x-sade-authentication"] == "required"
    assert "x-sade-authentication-mechanism" not in operation
    assert "security" not in operation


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
    # the unread rule is on /internal/**, which /orders never reaches: Spring goes on to anyRequest()
    assert auth[("GET", "/orders")] == "anonymous"


def test_no_security_configuration_makes_no_claim():
    auth = _auth(None)
    assert auth.pop(("GET", "/public/admin")) == "unknown"  # the annotation alone never establishes method security
    assert set(auth.values()) == {None}


def test_method_security_annotation_without_enable_is_not_claimed():
    open_chain = LAMBDA_CHAIN.replace("@EnableMethodSecurity ", "")
    assert _auth(open_chain)[("GET", "/public/admin")] == "unknown"
    secured = LAMBDA_CHAIN.replace("@EnableMethodSecurity", "@EnableMethodSecurity(securedEnabled = false)")
    controller = """package shop;
@RestController class ShopController { @Secured("ROLE_A") @GetMapping("/public/x") String x() { return ""; } }
"""
    assert _auth(secured, controller)[("GET", "/public/x")] == "unknown"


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
    ("/users/a*", "/users/{id}", False),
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


def _config(body: str) -> str:
    return "@Configuration class SecurityConfig {\n" + body + "\n}\n"


@pytest.mark.parametrize(("security", "api", "expected"), [
    pytest.param(_config("""
      @Bean @Order(0) SecurityFilterChain api(HttpSecurity http) throws Exception {
        return http.securityMatcher("/orders/**").authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }
      @Bean @Order(1) SecurityFilterChain web(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build(); }"""),
        ("GET", "/orders"), "required", id="order-zero-is-an-order"),
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.requestMatchers(HttpMethod.POST).hasRole("ADMIN")
          .anyRequest().permitAll()).build(); }"""),
        ("POST", "/orders"), "required", id="method-only-matcher-takes-every-path"),
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.requestMatchers(new AntPathRequestMatcher("/orders", "GET")).permitAll()
          .anyRequest().authenticated()).build(); }"""),
        ("POST", "/orders"), "required", id="ant-path-request-matcher-method"),
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.regexMatchers("/orders.*").authenticated()
          .anyRequest().permitAll()).build(); }"""),
        ("GET", "/orders"), None, id="unread-matcher-stops"),
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> { common(a); a.anyRequest().permitAll(); }).build(); }"""),
        ("GET", "/orders"), None, id="helper-adds-rules"),
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(this::rules).build(); }"""),
        ("GET", "/orders"), None, id="customizer-reference"),
    pytest.param(_config("""
      @Bean @Order(1) SecurityFilterChain api(HttpSecurity http) throws Exception {
        return http.securityMatchers().requestMatchers("/orders/**").and()
          .authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }
      @Bean @Order(2) SecurityFilterChain web(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build(); }"""),
        ("GET", "/orders"), None, id="empty-security-matchers-scope"),
    pytest.param(_config("""
      @Bean @Order(1) @Profile("local") SecurityFilterChain local(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build(); }
      @Bean @Order(2) SecurityFilterChain prod(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), None, id="conditional-chain"),
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.requestMatchers("/orders").access("permitAll")
          .anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), "anonymous", id="access-permit-all"),
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.requestMatchers("/orders").access(manager)
          .anyRequest().permitAll()).build(); }"""),
        ("GET", "/orders"), None, id="access-manager-not-read"),
    pytest.param(_config("""
      @Bean @Order(1) SecurityFilterChain oauth(HttpSecurity http) throws Exception {
        return http.requestMatcher(new AntPathRequestMatcher("/oauth/**")).authorizeRequests()
          .anyRequest().authenticated().and().build(); }
      @Bean @Order(2) SecurityFilterChain web(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build(); }"""),
        ("GET", "/orders"), "anonymous", id="singular-request-matcher-scope"),
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.requestMatchers(antMatcher("/orders")).permitAll()
          .anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), "anonymous", id="static-ant-matcher-helper"),
    pytest.param(_config("""
      @Bean @Order(Ordered.HIGHEST_PRECEDENCE + 1) SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build(); }"""),
        ("GET", "/orders"), "anonymous", id="order-expression-on-the-only-chain"),
    # method-security expressions are read: one that lets anonymous callers in does not make the API required
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.requestMatchers("/orders").permitAll()
          .anyRequest().authenticated()).build(); }""").replace("@Configuration", "@Configuration @EnableMethodSecurity(securedEnabled = true)"),
        ("GET", "/orders"), "anonymous", id="no-method-security-on-handler"),
    # the anonymous role lets unauthenticated callers in
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.requestMatchers("/orders").hasAnyRole("USER", "ANONYMOUS")
          .anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), None, id="anonymous-role"),
    # formLogin(...).permitAll() opens the login page ahead of the authorization rules
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated())
          .formLogin(f -> f.loginPage("/orders").permitAll()).build(); }"""),
        ("GET", "/orders"), "anonymous", id="form-login-permit-all"),
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated())
          .oauth2Login(o -> o.permitAll()).build(); }"""),
        ("GET", "/orders"), "required", id="oauth2-login-opens-only-its-own-paths"),
    # trailing and missing leading slashes are matched differently by Spring
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.requestMatchers("/orders/").permitAll()
          .anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), None, id="trailing-slash-pattern-takes-some-requests"),
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.requestMatchers("orders").permitAll()
          .anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), None, id="no-leading-slash"),
    # a regex path variable takes only some values of the API's variable
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.requestMatchers("/users/{id:[0-9]+}").permitAll()
          .anyRequest().authenticated()).build(); }"""),
        ("GET", "/users/{id}"), None, id="regex-variable-pattern"),
    # web.ignoring(): a chained matcher is read, an unread one stops the decision
    pytest.param(_config("""
      @Bean WebSecurityCustomizer w() { return web -> web.ignoring().antMatchers("/a").antMatchers("/orders"); }
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), "anonymous", id="chained-ignoring"),
    pytest.param(_config("""
      @Bean WebSecurityCustomizer w() { return web -> web.ignoring().regexMatchers("/ord.*"); }
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), None, id="unread-ignoring-matcher"),
    # a DefaultSecurityFilterChain bean is a chain; a later securityMatcher replaces the earlier one
    pytest.param(_config("""
      @Bean DefaultSecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), "required", id="default-security-filter-chain"),
    pytest.param(_config("""
      @Bean @Order(1) SecurityFilterChain api(HttpSecurity http) throws Exception {
        return http.securityMatcher("/orders/**").securityMatcher("/internal/**")
          .authorizeHttpRequests(a -> a.anyRequest().permitAll()).build(); }
      @Bean @Order(2) SecurityFilterChain rest(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), "required", id="later-security-matcher-replaces"),
    # an object that is not the builder may have apply(); a configurer that is not applied is not a chain
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        mapper.apply(x);
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), "required", id="apply-on-other-object"),
    pytest.param("""
@Configuration class SecurityConfig {
  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }
}
class JwtConfigurer extends SecurityConfigurerAdapter<DefaultSecurityFilterChain, HttpSecurity> {
  @Override public void configure(HttpSecurity http) { http.addFilterBefore(f, X.class); }
}
""", ("GET", "/orders"), "required", id="unapplied-configurer"),
    # CORS preflight and actuator endpoint matchers do not take an ordinary API request
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.requestMatchers(CorsUtils::isPreFlightRequest).permitAll()
          .requestMatchers(EndpointRequest.toAnyEndpoint()).permitAll()
          .anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), "required", id="preflight-and-actuator-matchers"),
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.dispatcherTypeMatchers(DispatcherType.FORWARD).permitAll()
          .anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), "required", id="dispatcher-type-matchers"),
    # an @Order expression on one chain blocks the pick among several, even if another chain is ordered first
    pytest.param(_config("""
      @Bean @Order(0) SecurityFilterChain web(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build(); }
      @Bean @Order(Ordered.HIGHEST_PRECEDENCE + 1) SecurityFilterChain api(HttpSecurity http) throws Exception {
        return http.securityMatcher("/orders/**").authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), None, id="order-expression-among-chains"),
    pytest.param("""
@Configuration @Order(SecurityProperties.BASIC_AUTH_ORDER) class Open extends WebSecurityConfigurerAdapter {
  @Override protected void configure(HttpSecurity http) throws Exception { http.authorizeRequests().anyRequest().permitAll(); }
}
@Configuration @Order(200) class SecurityConfig extends WebSecurityConfigurerAdapter {
  @Override protected void configure(HttpSecurity http) throws Exception {
    http.antMatcher("/orders/**").authorizeRequests().anyRequest().authenticated(); }
}
""", ("GET", "/orders"), None, id="adapter-order-expression"),
    # rules under a branch depend on run-time values
    pytest.param(_config("""
      @Bean WebSecurityCustomizer ignore() { return web -> { if (off) { web.ignoring().anyRequest(); } }; }
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), None, id="conditional-ignoring"),
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        if (open) { return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build(); }
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), None, id="branching-returns"),
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> { if (open) a.requestMatchers("/orders").permitAll();
          a.anyRequest().authenticated(); }).build(); }"""),
        ("GET", "/orders"), None, id="branch-inside-lambda"),
    # the builder handed to a helper or a custom DSL may get rules this reader does not see
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        open(http);
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), None, id="builder-passed-to-helper"),
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        http.apply(new MyDsl());
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), None, id="custom-dsl"),
    # another configurer of HttpSecurity (OAuth2 resource server adapter) is a chain whose order is not read
    pytest.param("""
@Configuration class Resource extends ResourceServerConfigurerAdapter {
  @Override public void configure(HttpSecurity http) throws Exception { http.authorizeRequests().antMatchers("/orders/**").authenticated(); }
}
@Configuration class SecurityConfig extends WebSecurityConfigurerAdapter {
  @Override protected void configure(HttpSecurity http) throws Exception { http.authorizeRequests().anyRequest().permitAll(); }
}
""", ("GET", "/orders"), None, id="resource-server-adapter"),
    # SpEL operators are case-insensitive
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.requestMatchers("/orders").access("isAuthenticated() OR true")
          .anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), None, id="spel-or-uppercase"),
    # requiresChannel rules and logout / CSRF matchers are not authentication rules
    pytest.param(_config("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.requiresChannel(ch -> ch.anyRequest().requiresSecure())
          .logout(l -> l.logoutRequestMatcher(new AntPathRequestMatcher("/logout")).permitAll())
          .authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), "required", id="channel-and-logout-are-not-auth-rules"),
    # a lambda securityMatchers scope is read
    pytest.param(_config("""
      @Bean @Order(1) SecurityFilterChain api(HttpSecurity http) throws Exception {
        return http.securityMatchers(m -> m.requestMatchers("/internal/**"))
          .authorizeHttpRequests(a -> a.anyRequest().permitAll()).build(); }
      @Bean @Order(2) SecurityFilterChain rest(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }"""),
        ("GET", "/orders"), "required", id="lambda-security-matchers-scope"),
    # a class-level @Order does not order a @Bean chain
    pytest.param("""
@Configuration @Order(1) class SecurityConfig {
  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }
}
""", ("GET", "/orders"), "required", id="class-order-on-bean-chain"),
])
def test_rules_read_the_way_spring_decides(security, api, expected):
    assert _auth(security)[api] == expected


def test_adapter_default_order_is_100():
    auth = _auth("""
@Configuration @Order(200) class Open extends WebSecurityConfigurerAdapter {
  @Override protected void configure(HttpSecurity http) throws Exception { http.authorizeRequests().anyRequest().permitAll(); }
}
@Configuration class SecurityConfig extends WebSecurityConfigurerAdapter {
  @Override protected void configure(HttpSecurity http) throws Exception {
    http.antMatcher("/orders/**").authorizeRequests().anyRequest().authenticated();
  }
}
""")
    assert auth[("GET", "/orders")] == "required"


def test_post_authorize_keeps_the_api_required():
    controller = """package shop;
@RestController class ShopController {
  @PostAuthorize("hasRole('ADMIN')") @GetMapping("/public/report") String report() { return ""; }
}
"""
    assert _auth(LAMBDA_CHAIN, controller)[("GET", "/public/report")] == "required"


@pytest.mark.parametrize(("class_rule", "method_rule", "expected"), [
    ('@PreAuthorize("hasRole(\'ADMIN\')")', '@PreAuthorize("permitAll()")', "anonymous"),
    ('@RolesAllowed("ADMIN")', '@PermitAll', "anonymous"),
    ('@PreAuthorize("hasRole(\'ADMIN\')")', '@PermitAll', "required"),
    ('@PostAuthorize("hasRole(\'ADMIN\')")', '@PreAuthorize("permitAll()")', "required"),
])
def test_method_security_override_applies_only_within_one_check(class_rule, method_rule, expected):
    chain = LAMBDA_CHAIN.replace("@EnableMethodSecurity", "@EnableMethodSecurity(jsr250Enabled = true)")
    controller = f'''package shop;
@RestController {class_rule} class ShopController {{
  {method_rule} @GetMapping("/public/report") String report() {{ return ""; }}
}}'''
    assert _auth(chain, controller)[("GET", "/public/report")] == expected


def test_unresolved_method_security_survives_inventory_mapping():
    from sade_analysis_worker.mapping import MappingInputs, build_results

    files = {"src/main/java/shop/ShopController.java": CONTROLLER,
             "src/main/java/shop/ShopApplication.java": "package shop; @SpringBootApplication class ShopApplication {}",
             "src/main/java/shop/SecurityConfig.java": "package shop;\n" + LAMBDA_CHAIN.replace("@EnableMethodSecurity ", "")}
    artifacts = scan_snapshot(SourceSnapshot("example/shop", "https://github.com/example/shop", "a" * 40, None, files),
                              "security-rules")
    validate_artifacts(artifacts)
    code = artifacts["code_inventory.json"]
    inventory, _ = build_results(MappingInputs("security-rules", code_inventory=code))
    api = next(api for api in inventory["sade.apis"] if api["sade.path_template"] == "/public/admin")
    assert api["sade.code"]["access"][0]["name"] == "PreAuthorize"
    assert api["sade.access"]["auth"]["code"] == "unknown"


def test_servlet_path_setting_stops_url_rules():
    files = {"src/main/java/shop/ShopController.java": CONTROLLER,
             "src/main/java/shop/ShopApplication.java": "package shop; @SpringBootApplication class ShopApplication {}",
             "src/main/java/shop/SecurityConfig.java": "package shop;\n" + LAMBDA_CHAIN,
             "src/main/resources/application.yml": "spring:\n  mvc:\n    servlet:\n      path: /app\n"}
    artifacts = scan_snapshot(SourceSnapshot("example/shop", "https://github.com/example/shop", "a" * 40, None, files),
                              "security-rules")
    modes = {(a["method"], a["path"]): (a["code"].get("auth_evidence") or {}).get("mode")
             for a in artifacts["code_inventory.json"]["apis"]}
    assert modes[("GET", "/public/info")] is None
    assert modes[("GET", "/public/admin")] == "required"


def test_method_security_expressions_are_read():
    chain = LAMBDA_CHAIN.replace("@EnableMethodSecurity", "@EnableMethodSecurity(securedEnabled = true)")
    controller = """package shop;
@RestController class ShopController {
  @PreAuthorize("#oauth2.hasScope('server') or #name.equals('demo')") @GetMapping("/public/a") String a() { return ""; }
  @PreAuthorize("true") @GetMapping("/public/b") String b() { return ""; }
  @Secured("ROLE_ANONYMOUS") @GetMapping("/public/c") String c() { return ""; }
  @PreAuthorize("hasRole('ADMIN')") @GetMapping("/public/d") String d() { return ""; }
  @PreAuthorize("permitAll()") @GetMapping("/orders/e") String e() { return ""; }
}
"""
    auth = _auth(chain, controller)
    assert auth[("GET", "/public/a")] == "unknown"     # an expression that is not read
    assert auth[("GET", "/public/b")] == "anonymous"   # lets everyone in; the URL rule is permitAll
    assert auth[("GET", "/public/c")] == "anonymous"
    assert auth[("GET", "/public/d")] == "required"
    assert auth[("GET", "/orders/e")] == "required"    # the URL rule already requires authentication


LOGIN_CONTROLLER = """package shop;
@RestController class ShopController {
  @GetMapping("/login") String login() { return ""; }
  @GetMapping("/signin") String signin() { return ""; }
  @GetMapping("/logout") String logout() { return ""; }
  @GetMapping("/bye") String bye() { return ""; }
  @GetMapping("/orders") String orders() { return ""; }
  @GetMapping("/orders/latest") String latest() { return ""; }
}
"""


@pytest.mark.parametrize(("body", "expected"), [
    pytest.param("""return http.authorizeHttpRequests(a -> a.anyRequest().authenticated())
        .formLogin(f -> f.loginPage("/signin").permitAll()).build();""",
        {"/signin": "anonymous", "/login": "required"}, id="custom-login-page-replaces-default"),
    pytest.param("""return http.authorizeHttpRequests(a -> a.anyRequest().authenticated())
        .logout(l -> l.logoutUrl("/bye").permitAll()).build();""",
        {"/bye": "anonymous", "/logout": "required", "/login": None}, id="logout-success-url-default"),
    pytest.param("""return http.authorizeHttpRequests(a -> a.anyRequest().authenticated())
        .formLogin(f -> f.loginPage("/signin")).logout(l -> l.permitAll()).build();""",
        {"/login": "required", "/signin": None, "/orders": "required"}, id="logout-uses-custom-login-page"),
    pytest.param("""return http.authorizeHttpRequests(a -> a.anyRequest().authenticated())
        .logout(l -> l.permitAll()).formLogin(f -> f.loginPage("/signin").permitAll()).build();""",
        {"/login": "required", "/signin": "anonymous"}, id="login-page-has-its-own-permit-all"),
    pytest.param("""http.authorizeRequests().anyRequest().authenticated().and()
        .formLogin().loginPage("/signin").and().logout().permitAll();
        return http.build();""",
        {"/login": "required", "/signin": None}, id="legacy-logout-uses-custom-login-page"),
    pytest.param("""return http.authorizeHttpRequests(a -> a.anyRequest().authenticated())
        .formLogin(f -> f.loginPage("/signin"))
        .logout(l -> l.logoutSuccessUrl("/bye?done").permitAll()).build();""",
        {"/login": "required", "/signin": "required", "/bye": None}, id="explicit-logout-success-query"),
    pytest.param("""return http.authorizeHttpRequests(a -> a.anyRequest().authenticated())
        .logout(l -> l.logoutSuccessHandler(successHandler).permitAll()).build();""",
        {"/login": "required"}, id="custom-success-handler-has-no-success-url"),
    pytest.param("""return http.authorizeHttpRequests(a -> a.dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
        .anyRequest().authenticated()).logout(Customizer.withDefaults()).build();""",
        {"/logout": "required"}, id="permit-all-of-another-call-is-not-logout"),
    pytest.param("""http.authorizeRequests().anyRequest().authenticated().and()
        .formLogin().loginPage("/signin").permitAll().and().logout().logoutUrl("/bye");
        return http.build();""",
        {"/signin": "anonymous", "/bye": "required"}, id="legacy-chain-up-to-and"),
])
def test_login_permit_all_opens_only_its_own_urls(body, expected):
    auth = _auth(_config("@Bean SecurityFilterChain c(HttpSecurity http) throws Exception {\n" + body + "\n}"),
                 LOGIN_CONTROLLER)
    assert {path: auth[("GET", path)] for path in expected} == expected


@pytest.mark.parametrize(("body", "path", "expected"), [
    # 5.x http.requestMatchers().antMatchers(...) limits the chain's scope
    pytest.param("""
      @Bean @Order(1) SecurityFilterChain api(HttpSecurity http) throws Exception {
        http.requestMatchers().antMatchers("/internal/**").and().authorizeRequests().anyRequest().authenticated();
        return http.build(); }
      @Bean @Order(2) SecurityFilterChain web(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build(); }""",
        "/orders", "anonymous", id="legacy-request-matchers-scope"),
    # a HEAD-only rule takes the HEAD requests a GET handler also answers
    pytest.param("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.requestMatchers(HttpMethod.HEAD, "/orders").access(manager)
          .anyRequest().authenticated()).build(); }""",
        "/orders", None, id="head-rule-on-get-handler"),
    # case-insensitive AntPathRequestMatcher is not read
    pytest.param("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.requestMatchers(new AntPathRequestMatcher("/ORDERS", "GET", false))
          .permitAll().anyRequest().authenticated()).build(); }""",
        "/orders", None, id="case-insensitive-matcher"),
    # a regex variable is tested against a literal segment
    pytest.param("""
      @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.requestMatchers("/orders/{id:[0-9]+}").permitAll()
          .anyRequest().authenticated()).build(); }""",
        "/orders/latest", "required", id="regex-variable-against-literal"),
    # securityMatchers calls add up
    pytest.param("""
      @Bean @Order(1) SecurityFilterChain api(HttpSecurity http) throws Exception {
        return http.securityMatchers(m -> m.requestMatchers("/internal/**"))
          .securityMatchers(m -> m.requestMatchers("/orders"))
          .authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }
      @Bean @Order(2) SecurityFilterChain web(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build(); }""",
        "/orders", "required", id="security-matchers-add-up"),
])
def test_scope_and_partial_overlaps(body, path, expected):
    assert _auth(_config(body), LOGIN_CONTROLLER)[("GET", path)] == expected


@pytest.mark.parametrize(("boot", "patterns", "expected"), [
    ("2.7.18", '"/orders"', None),
    ("2.7.18", '"/orders", "/orders/"', "required"),
    ("3.2.0", '"/orders"', "required"),
])
def test_exact_ant_rule_accounts_for_boot_2_handler_slash_alias(boot, patterns, expected):
    chain = _config(f"""@Bean SecurityFilterChain c(HttpSecurity http) throws Exception {{
      return http.authorizeRequests().antMatchers({patterns}).authenticated().anyRequest().authenticated()
        .and().build();
    }}""")
    assert _auth(chain, boot=boot)[("GET", "/orders")] == expected


def test_boot_2_exact_ant_chain_scope_is_partial():
    chain = _config("""
      @Bean @Order(1) SecurityFilterChain api(HttpSecurity http) throws Exception {
        return http.antMatcher("/orders").authorizeRequests().anyRequest().authenticated().and().build();
      }
      @Bean @Order(2) SecurityFilterChain other(HttpSecurity http) throws Exception {
        return http.authorizeRequests().anyRequest().authenticated().and().build();
      }
    """)
    auth = _auth(chain, boot="2.7.18")
    assert auth[("GET", "/orders")] is None
    assert auth[("GET", "/public/info")] == "required"


@pytest.mark.parametrize("registry", [
    """http.authorizeHttpRequests(a -> {
      var rule = a.requestMatchers("/orders");
      rule.authenticated();
      a.anyRequest().authenticated();
    });""",
    """var rule = http.authorizeRequests().antMatchers("/orders");
    rule.authenticated().anyRequest().authenticated();""",
])
def test_stored_authorization_matcher_only_invalidates_its_chain(registry):
    chain = _config(f"""
      @Bean @Order(1) SecurityFilterChain api(HttpSecurity http) throws Exception {{
        http.securityMatcher("/orders/**");
        {registry}
        return http.build();
      }}
      @Bean @Order(2) SecurityFilterChain other(HttpSecurity http) throws Exception {{
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build();
      }}
    """)
    auth = _auth(chain)
    assert auth[("GET", "/orders")] is None
    assert auth[("GET", "/public/info")] == "required"


@pytest.mark.parametrize(("expression", "expected"), [
    ("hasRole(@roles.OWNER_ADMIN)", True),
    ("isAuthenticated() and @guard.owns(#id)", True),
    ("@guard.owns(#id)", None),
    ("#oauth2.hasScope('server') or #name.equals('demo')", None),
    ("isAuthenticated() == false", None),
    ("hasRole('A') ? true : false", None),
    ("permitAll()", False),
    ("hasAnyRole('USER', 'ANONYMOUS')", None),
])
def test_spel_reading(expression, expected):
    from sade_code_worker.scan.spring_boot.security_rules import spel_requires_authentication
    assert spel_requires_authentication(expression) is expected


@pytest.mark.parametrize("expression", [
    "@ss.hasAnyRoles('admin')", "@auth.hasRole('A')", "@guard.allow(hasRole('A'))", "hasAuthorityOrPublic()",
])
def test_bean_methods_named_like_spring_checks_are_not_read(expression):
    from sade_code_worker.scan.spring_boot.security_rules import spel_requires_authentication
    assert spel_requires_authentication(expression) is None


def test_login_url_after_permit_all_in_a_legacy_chain():
    auth = _auth(_config("""@Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
        http.authorizeRequests().anyRequest().authenticated().and().formLogin().permitAll().loginPage("/signin");
        return http.build(); }"""), LOGIN_CONTROLLER)
    assert (auth[("GET", "/signin")], auth[("GET", "/login")]) == ("anonymous", "required")


def test_legacy_scope_reads_every_chained_matcher():
    auth = _auth(_config("""
      @Bean @Order(1) SecurityFilterChain api(HttpSecurity http) throws Exception {
        http.requestMatchers().antMatchers("/internal/**").antMatchers("/orders/**").and()
          .authorizeRequests().anyRequest().authenticated();
        return http.build(); }
      @Bean @Order(2) SecurityFilterChain web(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build(); }"""), LOGIN_CONTROLLER)
    assert auth[("GET", "/orders/latest")] == "required"


def test_scope_with_http_method_is_not_read():
    auth = _auth(_config("""
      @Bean @Order(1) SecurityFilterChain api(HttpSecurity http) throws Exception {
        http.requestMatchers().antMatchers(HttpMethod.GET, "/orders/**").and()
          .authorizeRequests().anyRequest().authenticated();
        return http.build(); }
      @Bean @Order(2) SecurityFilterChain web(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build(); }"""), LOGIN_CONTROLLER)
    assert auth[("GET", "/orders/latest")] is None


@pytest.mark.parametrize("hook", ["@Component class JwtFilter extends OncePerRequestFilter {}",
                                  "class LoginCheck implements HandlerInterceptor {}"])
def test_openapi_leaves_permit_all_unconfirmed_when_an_own_filter_may_check_logins(hook):
    artifacts = _artifacts(LAMBDA_CHAIN, CONTROLLER + "\n" + hook)
    doc = next(doc for name, doc in artifacts.items() if name.startswith("OpenAPI/"))
    assert "security" not in doc["paths"]["/public/info"]["get"]
    assert any(issue["code"] == "SECURITY_UNRESOLVED" and issue["at"] == "/paths/~1public~1info/get"
               for issue in doc["x-sade"]["scan"]["issues"])
    assert _auth(LAMBDA_CHAIN, CONTROLLER + "\n" + hook)[("GET", "/public/info")] == "anonymous"
