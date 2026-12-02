"""Login checks a gateway or a Sa-Token filter makes become each API's auth evidence, read the way they run."""

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts

SHOP = """package shop;
@RestController class ShopController {
  @GetMapping("/public/info") String info() { return ""; }
  @GetMapping("/orders") String orders() { return ""; }
  @PostMapping("/orders") String order() { return ""; }
}
"""
REPORT = """package report;
@RestController class ReportController {
  @GetMapping("/reports") String reports() { return ""; }
}
"""
GATEWAY_YML = """spring:
  application:
    name: edge
  cloud:
    gateway:
      routes:
        - id: shop
          uri: lb://shop
          predicates:
            - Path=/shop/**
          filters:
            - StripPrefix=1
        - id: report
          uri: lb://report
          predicates:
            - Path=/report/**
          filters:
            - StripPrefix=1
secure:
  ignore:
    urls:
      - "/shop/public/**"
      - "/actuator/**"
"""
SA_FILTER = """package edge;
@Configuration class SaTokenConfig {
  @Bean public SaReactorFilter saFilter(IgnoreUrlsConfig ignore) {
    return new SaReactorFilter()
        .addInclude("/**")
        .setExcludeList(ignore.getUrls())
        .setAuth(obj -> {
          SaRouter.match(SaHttpMethod.OPTIONS).stop();
          SaRouter.match("/shop/**", r -> StpUtil.checkLogin());
          Map<Object, Object> rules = redisTemplate.opsForHash().entries("rules");
          for (Object key : rules.keySet()) { SaRouter.match((String) key, r -> StpUtil.checkPermission("x")); }
        });
  }
}
"""
IGNORE_CONFIG = """package edge;
@Component @ConfigurationProperties(prefix="secure.ignore")
class IgnoreUrlsConfig { private List<String> urls; public List<String> getUrls() { return urls; } }
"""

TOKEN_FILTER = """package shop;
class TokenFilter extends OncePerRequestFilter {
  protected void doFilterInternal(HttpServletRequest q, HttpServletResponse s, FilterChain c) {}
}
"""


def _scan(files: dict[str, str]) -> dict[tuple[str, str, str], dict | None]:
    artifacts = scan_snapshot(SourceSnapshot("example/mall", "https://github.com/example/mall", "a" * 40, None, files),
                              "gateway-login")
    validate_artifacts(artifacts)
    return {(api["service"]["name"], api["method"], api["path"]): api["code"].get("auth_evidence")
            for api in artifacts["code_inventory.json"]["apis"]}


def _mall(**extra: str) -> dict[str, str]:
    files = {
        "edge/src/main/java/edge/EdgeApplication.java": "package edge; @SpringBootApplication class EdgeApplication {}",
        "edge/src/main/resources/application.yml": GATEWAY_YML,
        "edge/src/main/java/edge/SaTokenConfig.java": SA_FILTER,
        "edge/src/main/java/edge/IgnoreUrlsConfig.java": IGNORE_CONFIG,
        "shop/src/main/java/shop/ShopApplication.java": "package shop; @SpringBootApplication class ShopApplication {}",
        "shop/src/main/java/shop/ShopController.java": SHOP,
        "shop/src/main/resources/application.yml": "spring:\n  application:\n    name: shop\n",
        "report/src/main/java/report/ReportApplication.java":
            "package report; @SpringBootApplication class ReportApplication {}",
        "report/src/main/java/report/ReportController.java": REPORT,
        "report/src/main/resources/application.yml": "spring:\n  application:\n    name: report\n",
    }
    files.update(extra)
    return files


def _mode(evidence: dict | None) -> str | None:
    return evidence["mode"] if evidence else None


def test_gateway_sa_token_filter_decides_the_services_behind_it():
    auth = _scan(_mall())
    orders = auth[("shop", "GET", "/orders")]
    assert orders["mode"] == "required"                      # /shop/orders: SaRouter.match("/shop/**") -> checkLogin
    assert "through_gateway" in orders["conditions"]
    assert {d["source"]["file"] for d in orders["declarations"]} == {"edge/src/main/java/edge/SaTokenConfig.java"}
    assert _mode(auth[("shop", "POST", "/orders")]) == "required"
    # /shop/public/** is on the exclude list bound from secure.ignore.urls, and shop checks no login of its own
    info = auth[("shop", "GET", "/public/info")]
    assert info["mode"] == "anonymous"
    assert info["declarations"][0]["values"] == ["/shop/public/**"]
    assert info["declarations"][0]["source"]["file"] == "edge/src/main/java/edge/SaTokenConfig.java"
    # /report/reports: no rule takes it before the Redis lookup, which is not read
    reports = auth[("report", "GET", "/reports")]
    assert reports["mode"] == "unknown" and "gateway_undecided" in reports["conditions"]


def test_a_published_port_that_skips_the_gateway_leaves_it_undecided():
    compose = """services:
  shop:
    build: ./shop
    ports:
      - "8080:8080"
  edge:
    build: ./edge
    ports:
      - "80:8080"
"""
    orders = _scan(_mall(**{"docker-compose.yml": compose}))[("shop", "GET", "/orders")]
    assert orders["mode"] == "unknown"
    # shop checks no login itself: the published port is a way in with no login at all
    assert orders["conditions"] == ["published_port_skips_gateway", "service_has_no_login_check"]
    assert [(d["name"], d["values"], d["source"]["file"]) for d in orders["declarations"]] == [
        ("SaRouter.match -> StpUtil.checkLogin()", ["/shop/**"], "edge/src/main/java/edge/SaTokenConfig.java"),
        ("published port in a compose file (same in production not confirmed)", ["8080"], "docker-compose.yml")]
    with_filter = _scan(_mall(**{"docker-compose.yml": compose, "shop/src/main/java/shop/TokenFilter.java": TOKEN_FILTER}))
    assert with_filter[("shop", "GET", "/orders")]["conditions"] == [
        "published_port_skips_gateway", "service_login_check_not_read"]


def test_a_profile_file_that_replaces_the_exclude_list_is_not_guessed():
    profile = {"edge/src/main/resources/application-prod.yml": "secure:\n  ignore:\n    urls:\n      - \"/shop/**\"\n"}
    auth = _scan(_mall(**profile))
    assert _mode(auth[("shop", "GET", "/public/info")]) == "unknown"
    assert _mode(auth[("shop", "GET", "/orders")]) == "unknown"


def test_a_backend_with_its_own_filter_is_not_called_open():
    auth = _scan(_mall(**{"shop/src/main/java/shop/TokenFilter.java": TOKEN_FILTER}))
    assert _mode(auth[("shop", "GET", "/public/info")]) is None
    assert _mode(auth[("shop", "GET", "/orders")]) == "required"


def test_gateway_spring_security_rules_apply_to_the_forwarded_paths():
    chain = """package edge;
@Configuration class EdgeSecurity {
  @Bean SecurityWebFilterChain chain(ServerHttpSecurity http) {
    return http.authorizeExchange(e -> e
        .pathMatchers("/shop/public/**").permitAll()
        .anyExchange().authenticated()).build();
  }
}
"""
    files = _mall(**{"edge/src/main/java/edge/EdgeSecurity.java": chain})
    del files["edge/src/main/java/edge/SaTokenConfig.java"]
    auth = _scan(files)
    assert _mode(auth[("shop", "GET", "/orders")]) == "required"
    assert _mode(auth[("report", "GET", "/reports")]) == "required"
    assert _mode(auth[("shop", "GET", "/public/info")]) == "anonymous"


def test_sa_interceptor_decides_the_application_s_own_apis():
    config = """package shop;
@Configuration class WebConfig implements WebMvcConfigurer {
  public void addInterceptors(InterceptorRegistry registry) {
    registry.addInterceptor(new SaInterceptor(handle -> StpUtil.checkLogin()))
        .addPathPatterns("/**")
        .excludePathPatterns("/public/**");
  }
}
"""
    files = {"src/main/java/shop/ShopApplication.java": "package shop; @SpringBootApplication class ShopApplication {}",
             "src/main/java/shop/ShopController.java": SHOP, "src/main/java/shop/WebConfig.java": config}
    auth = _scan(files)
    modes = {key[1:]: _mode(value) for key, value in auth.items()}
    assert modes[("GET", "/orders")] == "required"
    assert modes[("POST", "/orders")] == "required"
    assert modes[("GET", "/public/info")] == "anonymous"


def test_actuator_paths_on_the_gateway_exclude_list_are_open():
    pom = """<project><modelVersion>4.0.0</modelVersion><artifactId>edge</artifactId><dependencies>
      <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-actuator</artifactId></dependency>
    </dependencies></project>"""
    yml = GATEWAY_YML + "management:\n  endpoints:\n    web:\n      exposure:\n        include: '*'\n"
    auth = _scan(_mall(**{"edge/pom.xml": pom, "edge/src/main/resources/application.yml": yml}))
    env = auth[("edge", "GET", "/actuator/env")]
    assert env["mode"] == "anonymous"
    assert env["declarations"][0]["values"] == ["/actuator/**"]


def test_set_list_replaces_and_unread_before_auth_stops_the_reading():
    replaced = SA_FILTER.replace('.addInclude("/**")', '.addInclude("/**").addExclude("/shop/**")')
    auth = _scan(_mall(**{"edge/src/main/java/edge/SaTokenConfig.java": replaced}))
    assert _mode(auth[("shop", "GET", "/orders")]) == "required"     # setExcludeList dropped /shop/**
    headers = SA_FILTER.replace(".setAuth(", ".setBeforeAuth(obj -> SaHolder.getResponse().setHeader(\"X-A\", \"1\"))\n.setAuth(")
    assert _mode(_scan(_mall(**{"edge/src/main/java/edge/SaTokenConfig.java": headers}))[("shop", "GET", "/public/info")]) == "anonymous"
    helper = SA_FILTER.replace(".setAuth(", ".setBeforeAuth(obj -> TokenGuard.verify())\n.setAuth(")
    assert _mode(_scan(_mall(**{"edge/src/main/java/edge/SaTokenConfig.java": helper}))[("shop", "GET", "/public/info")]) == "unknown"
