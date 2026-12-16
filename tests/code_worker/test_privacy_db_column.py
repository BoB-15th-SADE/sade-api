"""A privacy database sink names the column a value is stored in when the SQL and the arguments show it: Spring
JdbcTemplate.update with positional `?` placeholders (INSERT ... (columns) VALUES, UPDATE ... SET). Anything not read
one value per placeholder keeps the sink without a column."""
import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.spring_boot.sql_statements import placeholder_targets

CONTROLLER = """package demo;
import org.springframework.web.bind.annotation.*;
import org.springframework.jdbc.core.JdbcTemplate;
@RestController
class MemberController {
  private final JdbcTemplate jdbc;
  MemberController(JdbcTemplate jdbc) { this.jdbc = jdbc; }
  @PostMapping("/varargs")
  String varargs(@RequestParam String email, @RequestParam String phone) {
    jdbc.update("INSERT INTO members(email, phone) VALUES (?, ?)", email, phone);
    return "ok"; }
  @PostMapping("/array")
  String array(@RequestParam String email) {
    jdbc.update("INSERT INTO members(nick, email) VALUES (?, ?)", new Object[]{"guest", email});
    return "ok"; }
  @PostMapping("/update")
  String update(@RequestParam String email, @RequestParam String phone) {
    jdbc.update("UPDATE members SET phone = ? WHERE email = ?", phone, email);
    return "ok"; }
  @PostMapping("/twice")
  String twice(@RequestParam String email) {
    jdbc.update("INSERT INTO members(email, login) VALUES (?, ?)", email, email);
    return "ok"; }
  @PostMapping("/dynamic")
  String dynamic(@RequestParam String email, @RequestParam String table) {
    jdbc.update("INSERT INTO " + table + "(email) VALUES (?)", email);
    return "ok"; }
  @PostMapping("/no-columns")
  String noColumns(@RequestParam String email) {
    jdbc.update("INSERT INTO members VALUES (?)", email);
    return "ok"; }
  @PostMapping("/count")
  String count(@RequestParam String email) {
    jdbc.update("INSERT INTO members(email, phone) VALUES (?, ?)", email);
    return "ok"; }
  @PostMapping("/wrapped")
  String wrapped(@RequestParam String email) {
    jdbc.update("INSERT INTO members(email) VALUES (LOWER(?))", email);
    return "ok"; }
}
"""


@pytest.fixture(scope="module")
def scanned():
    files = {"pom.xml": "<project><artifactId>acme</artifactId></project>",
             "src/main/java/demo/MemberController.java": CONTROLLER}
    return scan_snapshot(SourceSnapshot("acme/demo", "https://github.com/acme/demo", "a" * 40, None, files), "scan-1")


@pytest.fixture(scope="module")
def taints(scanned):
    return {api["path"]: api["code"]["privacy_taint"] for api in scanned["code_inventory.json"]["apis"]}


def _database(taint: dict) -> list[tuple[str, str | None]]:
    return sorted(((finding["source"]["field"], finding["sink"].get("column")) for finding in taint["findings"]
                   if finding["sink"]["kind"] == "database"), key=lambda item: (item[0], item[1] or ""))


def test_varargs_name_each_fields_own_column(taints):
    assert _database(taints["/varargs"]) == [("email", "email"), ("phone", "phone")]
    sink = next(f["sink"] for f in taints["/varargs"]["findings"] if f["source"]["field"] == "email")
    assert (sink["table"], sink["column"], sink["operation"]) == ("members", "email", "write")


def test_object_array_elements_are_bound_in_order(taints):
    assert _database(taints["/array"]) == [("email", "email")]


def test_update_set_names_the_column_and_a_where_value_has_none(taints):
    # the WHERE value is still handed to the database (a database finding as before), but stored in no column
    assert _database(taints["/update"]) == [("email", None), ("phone", "phone")]


def test_one_value_in_two_columns_gives_one_finding_per_column(taints):
    assert _database(taints["/twice"]) == [("email", "email"), ("email", "login")]


@pytest.mark.parametrize("path", ["/dynamic", "/no-columns", "/count", "/wrapped"])
def test_no_column_when_the_binding_is_not_read(taints, path):
    assert _database(taints[path]) == [("email", None)]
    assert taints[path]["status"] == "complete"


def test_code_flow_privacy_flows_carry_the_column(scanned):
    flows = scanned["code_flow.json"]["privacy_flows"]["flows"]
    found = sorted((flow["entry_api"]["path"], flow["sink"].get("column") or "") for flow in flows
                   if flow["entry_api"]["path"] in {"/varargs", "/update"})
    assert found == [("/update", ""), ("/update", "phone"), ("/varargs", "email"), ("/varargs", "phone")]


@pytest.mark.parametrize("sql, expected", [
    ("INSERT INTO t(a, b) VALUES (?, ?), (?, ?)", [("a", True), ("b", True), ("a", True), ("b", True)]),
    ("UPDATE t SET a = ?, b = COALESCE(?, b) WHERE id = ?", [("a", True), (None, True), (None, False)]),
    ("INSERT INTO t(a, b) VALUES (?, 'x?')", [("a", True)]),
    ("INSERT INTO t VALUES (?)", None),
    ("INSERT INTO t(a) SELECT ?", None),
    ("INSERT INTO t(a) VALUES (?) ON CONFLICT (a) DO UPDATE SET a = ?", None),
    ("UPDATE t SET a = :a WHERE id = :id", None),
    ("UPDATE t SET a = ? WHERE id = ? LIMIT ?", None),
    ("DELETE FROM t WHERE id = ?", None),
    ("INSERT INTO t(a) VALUES (?); INSERT INTO u(b) VALUES (?)", None),
])
def test_placeholder_targets(sql, expected):
    assert placeholder_targets(sql) == expected
