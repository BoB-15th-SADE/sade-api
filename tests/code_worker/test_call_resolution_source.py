"""A5: call targets read from the source alone - expression types, inherited and static methods, every
implementation, and the measuring tool."""

import textwrap
from pathlib import Path

from sade_code_worker.devtools.call_coverage import measure

from .test_java_call_evidence import CONTROLLER, _scan, _table_sets
from .test_privacy_flows import scan as privacy_scan

REPO = """
    class Repo extends BaseRepo {
        JdbcTemplate jdbc;
        void run() { jdbc.queryForList("SELECT name FROM repo_items"); }
    }
    abstract class BaseRepo {
        JdbcTemplate jdbc;
        void inherited() { jdbc.queryForList("SELECT name FROM base_items"); }
    }
    interface Defaults { default void fallback() { new Repo().run(); } }
    class Util {
        static JdbcTemplate jdbc;
        static void save() { jdbc.queryForList("SELECT name FROM util_items"); }
    }
"""


def _java(controller: str, extra: str = REPO) -> dict[str, set[str]]:
    source = textwrap.dedent("""
        package shop;
        import org.springframework.jdbc.core.JdbcTemplate;
        import java.util.*;
        """) + textwrap.dedent(controller) + textwrap.dedent(extra)
    return _table_sets(_scan({CONTROLLER: source}))


def test_receiver_types_from_calls_inherited_fields_lambdas_and_var():
    got = _java("""
        abstract class Base { Repo inheritedRepo; }
        @RestController class Orders extends Base {
            Factory factory;
            List<Repo> repos;
            @GetMapping("/chain") void chain() { factory.repo().run(); }
            @GetMapping("/field") void field() { inheritedRepo.run(); }
            @GetMapping("/lambda") void lambda() { repos.forEach(r -> r.run()); }
            @GetMapping("/stream") void stream() { repos.stream().filter(r -> r != null).forEach(r -> r.run()); }
            @GetMapping("/var") void var() { var r = new Repo(); r.run(); }
        }
        class Factory { Repo repo() { return new Repo(); } }
        """)
    for path in ("/chain", "/field", "/lambda", "/stream", "/var"):
        assert got.get(path) == {"repo_items"}, path


def test_inherited_and_default_methods_are_found_on_the_receiver():
    got = _java("""
        @RestController class Orders implements Defaults {
            Repo repo;
            @GetMapping("/inherited") void inherited() { repo.inherited(); }
            @GetMapping("/default") void byDefault() { fallback(); }
        }
        """)
    assert got.get("/inherited") == {"base_items"}
    assert got.get("/default") == {"repo_items"}


def test_static_calls_into_other_classes_and_static_imports():
    got = _java("""
        @RestController class Orders {
            @GetMapping("/static") void byClass() { Util.save(); }
        }
        """)
    assert got.get("/static") == {"util_items"}
    source = textwrap.dedent("""
        package shop;
        import static shop.Util.save;
        @RestController class Orders { @GetMapping("/imported") void imported() { save(); } }
        """)
    util = textwrap.dedent("""
        package shop;
        import org.springframework.jdbc.core.JdbcTemplate;
        public class Util { static JdbcTemplate jdbc; static void save() { jdbc.queryForList("SELECT name FROM util_items"); } }
        """)
    flow = _scan({CONTROLLER: source, "shop/src/main/java/shop/Util.java": util})
    assert _table_sets(flow).get("/imported") == {"util_items"}


def test_a_single_profile_implementation_is_followed():
    got = _java("""
        @RestController class Orders {
            @org.springframework.beans.factory.annotation.Autowired Store store;
            @GetMapping("/store") void save() { store.save(); }
        }
        interface Store { void save(); }
        @org.springframework.stereotype.Repository @org.springframework.context.annotation.Profile("jdbc")
        class JdbcStore implements Store {
            JdbcTemplate jdbc;
            public void save() { jdbc.queryForList("SELECT name FROM store_items"); }
        }
        """)
    assert got.get("/store") == {"store_items"}


def test_privacy_follows_every_implementation():
    files = {
        "pom.xml": "<project><artifactId>demo</artifactId></project>",
        "src/main/java/demo/C.java": textwrap.dedent("""
            package demo;
            import org.springframework.web.bind.annotation.*;
            @RestController
            public class C {
                private final Notifier notifier;
                C(Notifier notifier) { this.notifier = notifier; }
                @GetMapping("/n") public String n(@RequestParam String email) { notifier.send(email); return ""; }
            }
            """),
        "src/main/java/demo/Notifier.java": "package demo;\npublic interface Notifier { void send(String to); }\n",
        "src/main/java/demo/MailNotifier.java": textwrap.dedent("""
            package demo;
            @lombok.extern.slf4j.Slf4j
            public class MailNotifier implements Notifier { public void send(String to) { log.info("mail {}", to); } }
            """),
        "src/main/java/demo/QuietNotifier.java":
            "package demo;\npublic class QuietNotifier implements Notifier { public void send(String to) { } }\n",
    }
    taint = privacy_scan(files)["code_inventory.json"]["apis"][0]["code"]["privacy_taint"]
    assert taint["status"] == "complete"
    assert {(f["source"]["field"], f["sink"]["kind"], f["sink"]["function"]) for f in taint["findings"]} == {
        ("email", "log", "MailNotifier.send")}


def test_the_measuring_tool_sorts_call_sites(tmp_path: Path):
    root = tmp_path / "shop"
    (root / "src/main/java/shop").mkdir(parents=True)
    (root / "src/main/resources").mkdir(parents=True)
    (root / "src/main/resources/application.yml").write_text(
        "spring:\n  application:\n    name: shop\n  datasource:\n    url: jdbc:postgresql://db/shop\n", encoding="utf-8")
    (root / "src/main/java/shop/Orders.java").write_text(textwrap.dedent("""
        package shop;
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Orders {
            Repo repo;
            Object mystery;
            @GetMapping("/x") String x() {
                repo.run();
                mystery.toString().trim();
                return "".trim();
            }
        }
        class Repo { JdbcTemplate jdbc; void run() { jdbc.queryForList("SELECT 1"); } }
        """), encoding="utf-8")
    report = measure(root)
    java = report["languages"]["java"]
    assert java["followed"] == 1 and java["sink"] == 1 and java["library"] >= 1
    assert java["total"] == sum(java[name] for name in ("sink", "followed", "generated", "library", "ambiguous",
                                                       "not_found", "unresolved", "type_unknown"))


def test_a_profile_or_conditional_implementation_keeps_its_condition_on_the_path():
    flow = _scan({CONTROLLER: textwrap.dedent("""
        package shop;
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Orders {
            @org.springframework.beans.factory.annotation.Autowired Store store;
            @GetMapping("/store") void save() { store.save(); }
        }
        interface Store { void save(); }
        @org.springframework.stereotype.Repository @org.springframework.context.annotation.Profile("jdbc")
        class JdbcStore implements Store {
            JdbcTemplate jdbc;
            public void save() { jdbc.queryForList("SELECT name FROM jdbc_items"); }
        }
        @org.springframework.stereotype.Repository
        @org.springframework.boot.autoconfigure.condition.ConditionalOnProperty("store.memory")
        class MemoryStore implements Store {
            JdbcTemplate jdbc;
            public void save() { jdbc.queryForList("SELECT name FROM memory_items"); }
        }
        """)})
    via = {edge["database"]["tables"][0]["name"]: edge["via"] for edge in flow["edges"]
           if edge["kind"] == "database_access" and edge.get("entry_api", {}).get("path") == "/store"}
    assert set(via) == {"jdbc_items", "memory_items"}
    assert any(part.get("profile") == "jdbc" for part in via["jdbc_items"])
    assert any("ConditionalOnProperty" in part.get("handler", "") for part in via["memory_items"])
    assert not any(part.get("profile") for part in via["memory_items"])


def test_node_framework_parameters_count_as_library_calls(tmp_path: Path):
    root = tmp_path / "api"
    (root / "src").mkdir(parents=True)
    (root / "package.json").write_text('{"name": "api", "dependencies": {"express": "4"}}', encoding="utf-8")
    (root / "src/app.js").write_text(textwrap.dedent("""
        const express = require('express');
        const app = express();
        function helper(thing) { return thing.go(); }
        app.get('/x', (req, res, next) => {
            helper(req.query);
            req.custom.run();
            res.status(200).json({ ok: true });
            next();
        });
        app.listen(3000);
        """), encoding="utf-8")
    report = measure(root)
    unresolved = {site.split(" ", 2)[2] for site in report["unresolved_sites"]}
    # res and next come from the framework; req's own members and a helper's parameter stay unknown
    assert unresolved == {"req.custom.run", "thing.go"}


def test_array_methods_on_what_a_model_query_gave_back_are_not_database_calls(tmp_path: Path):
    from .test_node_privacy import _model_app
    files = _model_app("model.name")
    files["src/app.js"] = files["src/app.js"].replace(
        "res.json({ id: user.id });", "const rows = await User.findAll();\n  res.json(rows.map((row) => row.id));")
    for name, source in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(source, encoding="utf-8")
    report = measure(tmp_path)
    assert report["languages"]["node"]["sink"] == 2          # User.findOne and User.findAll, not rows.map
