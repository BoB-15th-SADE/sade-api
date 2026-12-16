"""Querydsl JPA execution sites and physical table mappings in Spring flows."""

import pytest

from sade_analysis_worker.mapping import MappingInputs, build_results
from sade_backend.models import DbAccess
from sade_code_worker.analysis.sensitive.validation import validate_flow as validate_sensitive_flow
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts


def _scan(java: str, *, extra: dict[str, str] | None = None, configured: bool = True) -> dict:
    files = {"app/src/main/java/x/Users.java": "package x;\n" + java, **(extra or {})}
    if configured:
        files["app/src/main/resources/application.yml"] = (
            "spring:\n  datasource:\n    url: jdbc:postgresql://db:5432/shop\n")
    artifacts = scan_snapshot(SourceSnapshot(
        "example/shop", "https://github.com/example/shop", "a" * 40, None, files), "querydsl")
    validate_artifacts(artifacts)
    validate_sensitive_flow(artifacts["code_flow.json"], [])
    return artifacts


def _edges(artifacts: dict) -> list[dict]:
    return [edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "database_access"]


@pytest.mark.parametrize(("query", "terminal"), [
    ("factory.selectFrom(QUser.user).where(QUser.user.enabled.isTrue())", "fetch"),
    ("factory.select(user.id).from(user).limit(1)", "fetchOne"),
    ("factory.from(user).select(user.name)", "fetchFirst"),
])
def test_only_executed_querydsl_queries_resolve_q_type_and_schema(query, terminal):
    edges = _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        import static x.QUser.user;
        @Entity @Table(name="app_users", schema="shop") class User { }
        @RestController class Users {
          JPAQueryFactory factory;
          @GetMapping("/users") Object users() {
            factory.selectFrom(user);
            return %s
                .%s();
          }
        }''' % (query, terminal)))
    assert len(edges) == 1
    assert edges[0]["entry_api"] == {"method": "GET", "path": "/users"}
    detail = edges[0]["database"]
    assert detail["technology"] == "jpa"
    assert detail["execution"] == {"type_name": "com.querydsl.jpa.impl.JPAQuery", "method_name": terminal}
    assert detail["operation"] == "read"
    assert "query" not in detail
    assert detail["tables"] == [{"name": "app_users", "schema": "shop"}]
    assert detail["statements"] == [{"command": "SELECT", "tables_complete": True,
                                     "tables": [{"name": "app_users", "schema": "shop", "access": "read"}]}]


def test_generated_generic_path_takes_precedence_over_class_name_and_is_linked_to_service():
    edges = _edges(_scan('''
        import com.querydsl.jpa.impl.*;
        import model.QAccount;
        @Entity @Table(name="wrong") class Account { }
        class Job {
          JPAQueryFactory factory;
          void run() {
            QAccount account = QAccount.account;
            JPAQuery<?> query = factory.selectFrom(account);
            query.fetch();
          }
        }''', extra={
            "app/src/main/java/model/QAccount.java": """package model;
                import com.querydsl.core.types.dsl.EntityPathBase;
                public class QAccount extends EntityPathBase<domain.User> { }""",
            "app/src/main/java/domain/User.java": """package domain;
                @Entity @Table(name="users") public class User { }""",
        }, configured=False))
    assert len(edges) == 1
    assert "entry_api" not in edges[0] and edges[0]["resolution"] == "unresolved"
    assert edges[0]["database"]["tables"] == [{"name": "users"}]
    assert any(ref["file"].endswith("domain/User.java") for ref in edges[0]["evidence"])


def test_missing_q_type_mapping_keeps_execution_without_guessing_table():
    edges = _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        import other.QUser;
        @Entity @Table(name="wrong") class User { }
        @RestController class Users {
          JPAQueryFactory factory;
          @GetMapping("/users") Object users() {
            return factory.selectFrom(QUser.user).fetch();
          }
        }'''))
    detail = edges[0]["database"]
    assert detail["tables"] is None
    assert detail["statements"] == [{"command": "SELECT", "tables_complete": False, "tables": None}]


def test_unrelated_factory_and_chained_result_are_ignored():
    edges = _edges(_scan('''
        import unrelated.JPAQueryFactory;
        @RestController class Users {
          JPAQueryFactory factory;
          com.querydsl.jpa.impl.JPAQueryFactory jpa;
          @GetMapping("/users") void users() {
            factory.selectFrom(QUser.user).fetchOne();
            jpa.getSomething().selectFrom(QUser.user).fetch();
          }
        }'''))
    assert edges == []


def test_query_object_with_no_generated_class_uses_imported_q_package():
    edges = _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQuery;
        import model.QUser;
        @Entity @Table(name="wrong") class User { }
        @RestController class Users {
          @GetMapping("/users") Object users() {
            return new JPAQuery<>(em).from(QUser.user).fetch();
          }
        }''', extra={"app/src/main/java/model/User.java": '''
            package model;
            @Entity @Table(name="users") public class User { }'''}))
    assert edges[0]["database"]["tables"] == [{"name": "users"}]


def test_query_variable_reassignment_does_not_reuse_stale_table():
    edges = _edges(_scan('''
        import com.querydsl.jpa.impl.*;
        @Entity @Table(name="users") class User { }
        @RestController class Users {
          JPAQueryFactory factory;
          @GetMapping("/users") void users(JPAQuery<?> dynamic) {
            JPAQuery<?> query = factory.selectFrom(QUser.user);
            query = dynamic;
            query.fetch();
          }
        }'''))
    assert len(edges) == 1
    assert edges[0]["database"]["tables"] is None


def test_association_alias_and_entity_join_reach_api_details_and_result_flow():
    artifacts = _scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        import static x.QUser.user;
        @Entity @Table(name="users") class User { @ManyToOne Team team; }
        @Entity @Table(name="teams") class Team {
          @ManyToMany @JoinTable(name="team_roles", schema="acl") java.util.Set<Role> roles;
        }
        @Entity @Table(name="roles") class Role { }
        @Entity @Table(name="tags") class Tag { }
        @RestController class Users {
          JPAQueryFactory factory;
          @GetMapping("/users") Object users() {
            QTeam team = new QTeam("t");
            return factory.select(user.id).from(user)
                .leftJoin(user.team, team).fetchJoin()
                .innerJoin(team.roles, QRole.role)
                .join(QTag.tag).on(QTag.tag.userId.eq(user.id)).fetch();
          }
        }''')
    mapped, flow = build_results(MappingInputs(
        "run", code_inventory=artifacts["code_inventory.json"], code_flow=artifacts["code_flow.json"]))
    api = next(item for item in mapped["sade.apis"] if item["sade.path_template"] == "/users")
    access = DbAccess.model_validate(api["sade.code"]["db_access"][0])
    assert access.statements[0].tables_complete
    assert [(table.name, table.access) for table in access.statements[0].tables] == [
        ("users", "read"), ("teams", "read"), ("roles", "read"), ("tags", "read"), ("team_roles", "read")]
    assert access.statements[0].tables[-1].schema_ == "acl"
    db_edge = next(edge for edge in flow["edges"] if edge["kind"] == "database")
    assert {(table["name"], table["operation"]) for table in db_edge["tables"]} == {
        ("users", "read"), ("teams", "read"), ("roles", "read"), ("tags", "read"), ("team_roles", "read")}


@pytest.mark.parametrize(("join", "known"), [
    (".leftJoin(user.unknown, QRole.role)", ["users"]),
    (".join(user.roles)", ["users", "roles"]),
    (".where(JPAExpressions.selectOne().from(QRole.role).exists())", ["users"]),
    (".where(user.team.name.eq(name))", ["users"]),
])
def test_unresolved_paths_and_nested_queries_keep_known_tables_without_claiming_completeness(join, known):
    edges = _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        import com.querydsl.jpa.JPAExpressions;
        @Entity @Table(name="users") class User {
          @ManyToMany java.util.List<Role> roles;
          @ManyToOne Team team;
        }
        @Entity @Table(name="roles") class Role { }
        @RestController class Users {
          JPAQueryFactory factory;
          @GetMapping("/users") Object users(String name) {
            var user = QUser.user;
            return factory.selectFrom(user)%s.fetch();
          }
        }''' % join))
    assert len(edges) == 1
    detail = edges[0]["database"]
    assert detail["tables"] is None
    assert detail["statements"] == [{
        "command": "SELECT", "tables_complete": False, "tables_incomplete_reason": "unresolved_mapping",
        "tables": [{"name": name, "access": "read"} for name in known]}]


@pytest.mark.parametrize(("action", "clause"), [
    ('update(user).set(user.name, "redacted")', "JPAUpdateClause"),
    ("delete(user)", "JPADeleteClause"),
])
def test_querydsl_dml_records_only_execute_and_maps_write_to_api_and_flow(action, clause):
    artifacts = _scan('''
        import com.querydsl.jpa.impl.*;
        @Entity @Table(name="users") class User { }
        @RestController class Users {
          JPAQueryFactory factory;
          @PostMapping("/users") void write() {
            QUser user = QUser.user;
            factory.update(user).set(user.name, "unused");
            factory.delete(user);
            var command = factory.%s.where(user.id.eq(1L));
            command.execute();
          }
        }''' % action)
    edges = _edges(artifacts)
    assert len(edges) == 1
    detail = edges[0]["database"]
    assert detail["execution"] == {"type_name": "com.querydsl.jpa.impl." + clause, "method_name": "execute"}
    assert detail["technology"] == "jpa"
    assert "query" not in detail and "redacted" not in str(detail)
    assert detail["operation"] == "write"
    assert detail["statements"] == [{
        "command": action.split("(")[0].upper(), "tables_complete": True,
        "tables": [{"name": "users", "access": "write"}]}]
    mapped, flow = build_results(MappingInputs(
        "run", code_inventory=artifacts["code_inventory.json"], code_flow=artifacts["code_flow.json"]))
    access = DbAccess.model_validate(mapped["sade.apis"][0]["sade.code"]["db_access"][0])
    assert access.statements[0].tables[0].access == "write"
    db_edge = next(edge for edge in flow["edges"] if edge["kind"] == "database")
    assert [(table["name"], table["operation"]) for table in db_edge["tables"]] == [("users", "write")]


def test_only_matching_querydsl_types_and_terminals_produce_edges():
    edges = _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        @RestController class Users {
          JPAQueryFactory factory;
          unrelated.JPAQueryFactory fake;
          @PostMapping("/users") void write() {
            fake.update(QUser.user).execute();
            factory.selectFrom(QUser.user).execute();
            factory.delete(QUser.user).fetch();
            factory.delete(dynamic()).execute();
          }
        }'''))
    assert len(edges) == 1
    assert edges[0]["database"]["statements"] == [
        {"command": "DELETE", "tables_complete": False, "tables": None}]


def test_intervening_query_mutation_prevents_complete_table_claim():
    edges = _edges(_scan('''
        import com.querydsl.jpa.impl.*;
        @Entity @Table(name="users") class User { }
        @RestController class Users {
          JPAQueryFactory factory;
          @GetMapping("/users") void users() {
            var query = factory.selectFrom(QUser.user);
            query.leftJoin(dynamic());
            query.fetch();
          }
        }'''))
    statement = edges[0]["database"]["statements"][0]
    assert statement["tables_complete"] is False
    assert statement["tables"] == [{"name": "users", "access": "read"}]


def test_local_factory_class_shadows_wildcard_import():
    edges = _edges(_scan('''
        import com.querydsl.jpa.impl.*;
        class JPAQueryFactory { }
        @RestController class Users {
          JPAQueryFactory factory;
          @GetMapping("/users") void users() {
            factory.selectFrom(QUser.user).fetch();
          }
        }'''))
    assert edges == []


@pytest.mark.parametrize("expr", ["ids", "alias"])
def test_local_subquery_never_claims_all_sources(expr):
    edge, = _edges(_scan(f'''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        import static x.QUser.user;
        @Entity @Table(name="users") class User {{ Long id; }}
        @Entity @Table(name="orders") class Order {{ Long userId; }}
        @RestController class Users {{
          JPAQueryFactory factory;
          @GetMapping("/users") Object users() {{
            var ids = factory.select(QOrder.order.userId).from(QOrder.order);
            var alias = ids;
            return factory.selectFrom(user).where(user.id.in({expr})).fetch();
          }}
        }}'''))
    statement, = edge["database"]["statements"]
    assert statement["tables"] == [{"name": "users", "access": "read"}]
    assert not statement["tables_complete"]


def test_unrelated_subquery_does_not_affect_scalar_predicate():
    edge, = _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        import static x.QUser.user;
        @Entity @Table(name="users") class User { Long id; }
        @RestController class Users {
          JPAQueryFactory factory;
          @GetMapping("/users") Object users() {
            var ignored = factory.selectFrom(user);
            Long id = 1L;
            return factory.selectFrom(user).where(user.id.eq(id)).fetch();
          }
        }'''))
    assert edge["database"]["statements"][0]["tables_complete"]
