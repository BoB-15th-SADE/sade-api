"""A RestTemplate request is a privacy HTTP sink whatever form its URL takes: a string literal, an @Value config
property, or a constant / variable the analyzer does not resolve. Data handed to the client leaves the service."""
import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

HEADER = """package demo;
import org.springframework.web.bind.annotation.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.client.RestTemplate;
import org.springframework.beans.factory.annotation.Value;
import org.slf4j.*;
"""


def _controller(name: str, field: str, url: str, path: str) -> str:
    return HEADER + f"""@RestController
class {name} {{
  private static final Logger log = LoggerFactory.getLogger({name}.class);
  private final JdbcTemplate jdbc;
  private final RestTemplate restTemplate;
  {field}
  {name}(JdbcTemplate jdbc, RestTemplate restTemplate) {{ this.jdbc = jdbc; this.restTemplate = restTemplate; }}
  @PostMapping("{path}")
  String signup(@RequestParam String email) {{
    log.info("signup {{}}", email);
    jdbc.update("INSERT INTO members(email) VALUES (?)", email);
    restTemplate.postForObject(
      {url}, email, String.class);
    return email;
  }}
}}
"""


@pytest.fixture(scope="module")
def taints():
    files = {
        "pom.xml": "<project><artifactId>acme</artifactId></project>",
        "src/main/resources/application.yml": "audit:\n  url: https://audit.example.com/events\n",
        "src/main/java/demo/LiteralController.java": _controller(
            "LiteralController", "", '"https://audit.example.com/events"', "/literal/signup"),
        "src/main/java/demo/ConfigController.java": _controller(
            "ConfigController", '@Value("${audit.url}") private String auditUrl;', "auditUrl", "/config/signup"),
        "src/main/java/demo/ConstantController.java": _controller(
            "ConstantController", 'private static final String AUDIT_URL = "https://audit.example.com/events";',
            "AUDIT_URL", "/constant/signup"),
        "src/main/java/demo/VariableController.java": _controller(
            "VariableController", "private String auditUrl;", "auditUrl + \"/events\"", "/variable/signup"),
    }
    artifacts = scan_snapshot(SourceSnapshot("acme/demo", "https://github.com/acme/demo", "a" * 40, None, files),
                              "scan-1")
    return {api["path"]: api["code"]["privacy_taint"] for api in artifacts["code_inventory.json"]["apis"]}


def _http(taint: dict) -> list[dict]:
    return [finding["sink"] for finding in taint["findings"]
            if finding["source"]["field"] == "email" and finding["sink"]["kind"] == "http"]


@pytest.mark.parametrize("path", ["/literal/signup", "/config/signup", "/constant/signup", "/variable/signup"])
def test_email_reaches_every_sink(taints, path):
    taint = taints[path]
    kinds = sorted({finding["sink"]["kind"] for finding in taint["findings"] if finding["source"]["field"] == "email"})
    assert kinds == ["database", "http", "log", "response"]
    assert taint["status"] == "complete" and taint["unresolved"] == []
    [sink] = _http(taint)
    assert sink["method"] == "POST" and sink["call"] == "postForObject"
    assert sink["line"] == 18                   # the call's own line, not the URL argument's


def test_literal_and_config_url_name_the_target(taints):
    for path in ("/literal/signup", "/config/signup"):
        [sink] = _http(taints[path])
        assert (sink["target"], sink["path"]) == ("audit.example.com", "/events")


@pytest.mark.parametrize("path", ["/constant/signup", "/variable/signup"])
def test_unresolved_url_is_a_sink_without_target(taints, path):
    [sink] = _http(taints[path])
    assert "target" not in sink and "path" not in sink


KOTLIN_HEADER = """package demo
import org.springframework.web.bind.annotation.*
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.client.RestTemplate
import org.springframework.beans.factory.annotation.Value
import org.slf4j.LoggerFactory
"""
KOTLIN_PATHS = ["/kt-literal/signup", "/kt-config/signup", "/kt-constant/signup", "/kt-variable/signup"]


def _kotlin_controller(name: str, field: str, url: str, path: str) -> str:
    return KOTLIN_HEADER + f"""private const val AUDIT_URL = "https://audit.example.com/events"
@RestController
class {name}(private val jdbc: JdbcTemplate, private val restTemplate: RestTemplate) {{
  private val log = LoggerFactory.getLogger({name}::class.java)
  {field}
  @PostMapping("{path}")
  fun signup(@RequestParam email: String): String {{
    log.info("signup {{}}", email)
    jdbc.update("INSERT INTO members(email) VALUES (?)", email)
    restTemplate.postForObject(
      {url}, email, String::class.java)
    return email
  }}
}}
"""


@pytest.fixture(scope="module")
def kotlin_taints():
    files = {
        "build.gradle.kts": 'plugins { kotlin("jvm") }\n',
        "src/main/resources/application.yml": "audit:\n  url: https://audit.example.com/events\n",
        "src/main/kotlin/demo/LiteralController.kt": _kotlin_controller(
            "LiteralController", "", '"https://audit.example.com/events"', KOTLIN_PATHS[0]),
        "src/main/kotlin/demo/ConfigController.kt": _kotlin_controller(
            "ConfigController", '@Value("\\${audit.url}") lateinit var auditUrl: String', "auditUrl", KOTLIN_PATHS[1]),
        "src/main/kotlin/demo/ConstantController.kt": _kotlin_controller(
            "ConstantController", "", "AUDIT_URL", KOTLIN_PATHS[2]),
        "src/main/kotlin/demo/VariableController.kt": _kotlin_controller(
            "VariableController", "var auditUrl: String = \"\"", 'auditUrl + "/events"', KOTLIN_PATHS[3]),
    }
    artifacts = scan_snapshot(SourceSnapshot("acme/demo", "https://github.com/acme/demo", "a" * 40, None, files),
                              "scan-1")
    return {api["path"]: api["code"]["privacy_taint"] for api in artifacts["code_inventory.json"]["apis"]}


@pytest.mark.parametrize("path", KOTLIN_PATHS)
def test_kotlin_email_reaches_every_sink(kotlin_taints, path):
    taint = kotlin_taints[path]
    kinds = sorted({finding["sink"]["kind"] for finding in taint["findings"] if finding["source"]["field"] == "email"})
    assert kinds == ["database", "http", "log", "response"]
    assert taint["status"] == "complete" and taint["unresolved"] == []
    [sink] = _http(taint)
    assert sink["method"] == "POST" and sink["call"] == "postForObject" and sink["line"] == 16


def test_kotlin_literal_url_names_the_target(kotlin_taints):
    [sink] = _http(kotlin_taints[KOTLIN_PATHS[0]])
    assert (sink["target"], sink["path"]) == ("audit.example.com", "/events")


@pytest.mark.parametrize("path", KOTLIN_PATHS[1:])
def test_kotlin_url_not_read_is_a_sink_without_target(kotlin_taints, path):
    [sink] = _http(kotlin_taints[path])          # the Kotlin path makes no edge for these: no target to fill
    assert "target" not in sink and "path" not in sink
