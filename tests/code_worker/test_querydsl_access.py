"""Querydsl JPA execution sites and physical table mappings in Spring flows."""

import pytest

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
