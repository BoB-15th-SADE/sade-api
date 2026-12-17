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
    (".where(JPAExpressions.selectOne().from(QMissing.missing).exists())", ["users"]),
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


def test_repository_override_uses_inherited_factory_and_paths_from_declaring_package():
    edges = _edges(_scan('''
        import model.Author;
        interface Authors extends BaseRepository<Author, Long> {
          Object findByEmail(String email);
          Object stats();
        }
        interface BaseRepository<T, ID> extends JpaRepository<T, ID> {}
        class AuthorsImpl extends support.BaseImpl<Author> implements Authors {
          public Object findByEmail(String email) {
            return Optional.ofNullable(factory.select(author).from(author)
                .where(author.email.eq(email)).fetchFirst());
          }
          public Object stats() {
            return factory.select(book.count()).from(author).innerJoin(author.books, book).fetch();
          }
        }
        @RestController class Users {
          Authors authors;
          @GetMapping("/email") Object email(String email) { return authors.findByEmail(email); }
          @GetMapping("/stats") Object stats() { return authors.stats(); }
          @GetMapping("/all") Object all() { return authors.findAll(); }
        }''', extra={
            "app/src/main/java/support/BaseImpl.java": '''package support;
                import model.QAuthor;
                import model.QBook;
                import com.querydsl.jpa.impl.JPAQueryFactory;
                public class BaseImpl<T> {
                  protected JPAQueryFactory factory;
                  protected QAuthor author = QAuthor.author;
                  protected QBook book = QBook.book;
                }''',
            "app/src/main/java/model/Author.java": '''package model;
                @Entity @Table(name="authors") public class Author {
                  @OneToMany @JoinColumn(name="author_id") java.util.List<Book> books;
                }''',
            "app/src/main/java/model/Book.java": '''package model;
                @Entity @Table(name="books") public class Book {}''',
        }))
    assert len(edges) == 3
    calls = {edge["entry_api"]["path"]: edge["database"] for edge in edges}
    assert calls["/all"]["execution"]["method_name"] == "findAll"
    assert calls["/email"]["execution"]["method_name"] == "fetchFirst"
    assert calls["/email"]["tables"] == [{"name": "authors"}]
    assert calls["/stats"]["execution"]["method_name"] == "fetch"
    assert calls["/stats"]["tables"] == [{"name": "authors"}, {"name": "books"}]


@pytest.mark.parametrize(("config", "expected"), [
    ("", [{"name": "user_account"}]),
    ("spring.jpa.hibernate.naming.physical-strategy=other.CustomStrategy", None),
    ("spring.jpa.hibernate.naming.implicit-strategy=other.CustomStrategy", None),
])
def test_boot_jpa_defaults_require_no_naming_overrides(config, expected):
    edge, = _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        @SpringBootApplication class App {}
        @Entity @Table class UserAccount {}
        @RestController class Users {
          JPAQueryFactory factory;
          @GetMapping("/accounts") Object accounts() {
            QUserAccount account = QUserAccount.userAccount;
            return factory.selectFrom(account).fetch();
          }
        }''', configured=False, extra={
            "app/build.gradle": 'implementation "org.springframework.boot:spring-boot-starter-data-jpa"',
            "app/src/main/resources/application.properties": config,
        }))
    assert edge["database"]["tables"] == expected


def test_inverse_collection_and_referenced_path_projection_add_only_reached_tables():
    edge, = _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        @Entity @Table(name="users") class User {
          @OneToMany(mappedBy="user") java.util.List<Post> posts;
        }
        @Entity @Table(name="posts") class Post {
          @ManyToOne @JoinColumn(name="user_id") User user;
          @ManyToOne Category category;
          @ManyToOne Tag tag;
        }
        @Entity @Table(name="categories") class Category { String name; }
        @Entity @Table(name="tags") class Tag { String name; }
        @RestController class Users {
          JPAQueryFactory factory;
          @GetMapping("/counts") Object counts() {
            QUser user = QUser.user;
            QPost post = QPost.post;
            var ignored = post.tag.name.lower();
            NumberExpression<Integer> score = post.category
                .name.lower().when("java").then(1).otherwise(0);
            return factory.selectFrom(user).leftJoin(user.posts, post)
                .select(user.name, score.sum(), post.count()).groupBy(user.id).fetch();
          }
        }'''))
    assert edge["database"]["tables"] == [
        {"name": "users"}, {"name": "posts"}, {"name": "categories"}]
    assert edge["database"]["statements"][0]["tables_complete"]


def test_lambda_parameter_shadows_inherited_factory():
    assert not _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        class Base { protected JPAQueryFactory factory; }
        @RestController class Users extends Base {
          @GetMapping("/users") void users(List<other.Factory> factories) {
            factories.forEach(factory -> factory.selectFrom(QUser.user).fetch());
          }
        }'''))


@pytest.mark.parametrize("mapping", ["@Entity(name=Names.USER)", "@Entity @Table(name=Names.USER)"])
def test_boot_defaults_do_not_replace_nonliteral_names(mapping):
    edge, = _edges(_scan(f'''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        @SpringBootApplication class App {{}}
        {mapping} class User {{}}
        @RestController class Users {{
          JPAQueryFactory factory;
          @GetMapping("/users") Object users() {{
            return factory.selectFrom(QUser.user).fetch();
          }}
        }}''', extra={
            "app/build.gradle": 'implementation "org.springframework.boot:spring-boot-starter-data-jpa"',
        }))
    assert edge["database"]["tables"] is None


@pytest.mark.parametrize("expression", [
    ".select(user.team.id)",
    ".select(user.team.missing)",
    ".join(user.posts)",
])
def test_missing_inverse_or_unproven_implicit_join_remains_incomplete(expression):
    edge, = _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        @Entity @Table(name="users") class User {
          @ManyToOne Team team;
          @OneToMany(mappedBy="missing") java.util.List<Post> posts;
        }
        @Entity @Table(name="teams") class Team { @Id Long id; }
        @Entity @Table(name="posts") class Post {}
        @RestController class Users {
          JPAQueryFactory factory;
          @GetMapping("/users") Object users() {
            QUser user = QUser.user;
            return factory.selectFrom(user)%s.fetch();
          }
        }''' % expression))
    assert edge["database"]["tables"] is None
    assert not edge["database"]["statements"][0]["tables_complete"]


def test_repository_method_implemented_by_superclass_reaches_only_matching_overload():
    edges = _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        @Entity @Table(name="users") class User {}
        @Entity @Table(name="other") class Other {}
        interface UsersRepository extends JpaRepository<User, Long> {
          Object search(String name);
        }
        class BaseQueries {
          protected JPAQueryFactory factory;
          public Object search(String name) { return factory.selectFrom(QUser.user).fetch(); }
          public Object search(Long id) { return factory.selectFrom(QOther.other).fetch(); }
        }
        class UsersRepositoryImpl extends BaseQueries implements UsersRepository {}
        @RestController class Users {
          UsersRepository repo;
          @GetMapping("/users") Object users(String name) { return repo.search(name); }
        }'''))
    edge, = [edge for edge in edges if edge.get("entry_api")]
    assert edge["database"]["execution"]["method_name"] == "fetch"
    assert edge["database"]["tables"] == [{"name": "users"}]


@pytest.mark.parametrize("implementation", ["AccountSearchImpl", "AccountsImpl"])
def test_jpa_fragment_dispatch_respects_overloads_and_keeps_standard_methods(implementation):
    edges = _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        @Entity @Table(name="accounts") class Account {}
        @Entity @Table(name="people") class Person {}
        @Entity @Table(name="logs") class Log {}
        interface Accounts extends JpaRepository<Account, Long>, AccountSearch {}
        interface AccountSearch {
          Object findByOwner(String name);
          Object findByOwner(Long id);
        }
        class %s implements AccountSearch {
          JPAQueryFactory factory;
          public Object findByOwner(String name) {
            return factory.selectFrom(QPerson.person).fetch();
          }
          public Object findByOwner(Long id) {
            return factory.selectFrom(QLog.log).fetch();
          }
        }
        @RestController class Users {
          Accounts accounts;
          @GetMapping("/search") Object search(String name) { return accounts.findByOwner(name); }
          @GetMapping("/all") Object all() { return accounts.findAll(); }
        }''' % implementation))
    calls = [(edge["entry_api"]["path"], edge["database"]["execution"]["method_name"],
              edge["database"]["tables"]) for edge in edges if edge.get("entry_api")]
    assert sorted(calls) == [("/all", "findAll", [{"name": "accounts"}]),
                             ("/search", "fetch", [{"name": "people"}])]


@pytest.mark.parametrize(("declaration", "implementation"), [
    ("Object findByOwner();", "Unrelated"),
    ('@Query("select a from Account a") Object findByOwner();', "AccountSearchImpl"),
])
def test_unrelated_implementation_or_declared_query_does_not_redirect_repository(declaration, implementation):
    edges = _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        @Entity @Table(name="accounts") class Account {}
        @Entity @Table(name="logs") class Log {}
        interface Accounts extends JpaRepository<Account, Long>, AccountSearch {}
        interface AccountSearch { %s }
        class %s implements AccountSearch {
          JPAQueryFactory factory;
          public Object findByOwner() { return factory.selectFrom(QLog.log).fetch(); }
        }
        @RestController class Users {
          Accounts accounts;
          @GetMapping("/search") Object search() { return accounts.findByOwner(); }
        }''' % (declaration, implementation)))
    edge, = [edge for edge in edges if edge.get("entry_api")]
    assert edge["database"]["execution"]["method_name"] == "findByOwner"


@pytest.mark.parametrize(("mapping", "complete"), [
    ('@ManyToOne @JoinColumn(name="team_fk")', True),
    ('@OneToOne @JoinColumn(name="team_fk")', True),
    ('@ManyToOne @JoinColumn(name="team_fk", referencedColumnName="code")', False),
    ('@OneToOne(mappedBy="user")', False),
])
def test_identifier_and_null_conditions_require_an_owning_primary_key_join(mapping, complete):
    edge, = _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        import static x.QUser.user;
        @Entity @Table(name="users") class User { %s Team team; }
        @Entity @Table(name="teams") class Team { @Id Long key; }
        @RestController class Users {
          JPAQueryFactory factory;
          @GetMapping("/users") Object find(Long key) {
            return factory.select(user.team.key).from(user)
                .where(user.team.key.eq(key).or(user.team.isNull())).fetch();
          }
        }''' % mapping))
    assert edge["database"]["statements"][0]["tables_complete"] is complete
    assert edge["database"]["tables"] == ([{"name": "users"}] if complete else None)


def test_projection_subquery_tracks_its_own_sources_and_correlated_outer_alias():
    edge, = _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        import com.querydsl.jpa.JPAExpressions;
        import model.*;
        import static model.QUser.user;
        @RestController class Users {
          JPAQueryFactory factory;
          @GetMapping("/users") Object find() {
            QPost subPost = new QPost("p");
            QTag subTag = new QTag("t");
            return factory.select(user.name, JPAExpressions.select(subPost.id.count())
                .from(subPost).join(subPost.tag, subTag).where(subPost.userId.eq(user.id)))
                .from(user).fetch();
          }
        }''', extra={
        "app/src/main/java/model/User.java": 'package model; @Entity @Table(name="users") class User {}',
        "app/src/main/java/model/Post.java": '''package model; @Entity @Table(name="posts") class Post {
            @ManyToOne Tag tag;
        }''',
        "app/src/main/java/model/Tag.java": 'package model; @Entity @Table(name="tags") class Tag {}',
    }))
    assert edge["database"]["tables"] == [{"name": "users"}, {"name": "posts"}, {"name": "tags"}]


def test_previous_fetch_is_a_scalar_input_not_a_subquery():
    edges = _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        @Entity @Table(name="users") class User {}
        @Entity @Table(name="posts") class Post {}
        @RestController class Users {
          JPAQueryFactory factory;
          @GetMapping("/users") Object find() {
            List<User> users = factory.selectFrom(QUser.user).fetch();
            var ids = users.stream().map(User::getId).toList();
            return factory.selectFrom(QPost.post).where(QPost.post.userId.in(ids)).fetch();
          }
        }'''))
    assert [edge["database"]["tables"] for edge in edges] == [[{"name": "users"}], [{"name": "posts"}]]


@pytest.mark.parametrize(("package", "expected"), [
    ("com.querydsl.jpa", [{"name": "users"}, {"name": "roles"}]),
    ("custom", None),
])
def test_exists_subquery_requires_a_querydsl_origin(package, expected):
    edge, = _edges(_scan(f"""
        import com.querydsl.jpa.impl.JPAQueryFactory;
        import {package}.JPAExpressions;
        @Entity @Table(name="users") class User {{}}
        @Entity @Table(name="roles") class Role {{}}
        @RestController class Users {{
          JPAQueryFactory factory;
          @GetMapping("/users") Object find() {{
            return factory.selectFrom(QUser.user)
                .where(JPAExpressions.selectOne().from(QRole.role).exists()).fetch();
          }}
        }}"""))
    assert edge["database"]["tables"] == expected


def test_multiple_wildcard_entity_packages_do_not_prove_a_missing_q_type():
    edge, = _edges(_scan("""
        import com.querydsl.jpa.impl.JPAQueryFactory;
        import a.*;
        import b.*;
        @RestController class Users {
          JPAQueryFactory factory;
          @GetMapping("/users") Object find() { return factory.selectFrom(QUser.user).fetch(); }
        }""", extra={
        f"app/src/main/java/{pkg}/User.java":
            f'package {pkg}; @Entity @Table(name="{pkg}_users") public class User {{}}'
        for pkg in ("a", "b")
    }))
    assert edge["database"]["tables"] is None


@pytest.mark.parametrize(("first", "expected"), [
    ("factory.select(QPerson.person.count()).from(QPerson.person)", [{"name": "people"}, {"name": "accounts"}]),
    ("dynamic", None),
])
def test_count_fetch_uses_both_arms_of_an_exhaustive_assignment(first, expected):
    edge, = _edges(_scan(f"""
        import com.querydsl.jpa.impl.*;
        @Entity @Table(name="accounts") class Account {{}}
        @Entity @Table(name="people") class Person {{}}
        @RestController class Users {{
          JPAQueryFactory factory;
          @GetMapping("/count") Object count(boolean flag, JPAQuery<?> dynamic) {{
            JPAQuery<?> count;
            if (flag) {{
              count = {first};
            }} else {{
              count = factory.select(QAccount.account.count()).from(QAccount.account);
            }}
            return count.fetchOne();
          }}
        }}"""))
    assert edge["database"]["tables"] == expected
    assert edge["database"]["statements"][0]["tables_complete"] == bool(expected)


@pytest.mark.parametrize("name,expected", [
    ("daily_totals", [{"name": "daily_totals"}]),
    ("totals", [{"name": "totals"}]),
    ("bad.identifier", None),
])
def test_boot_querydsl_explicit_logical_entity_name(name, expected):
    edge, = _edges(_scan('''
        import com.querydsl.jpa.impl.JPAQueryFactory;
        @SpringBootApplication class App {}
        @Entity(name="''' + name + '''") class DailyTotal {}
        @RestController class Reports {
          JPAQueryFactory factory;
          @GetMapping("/reports") Object list() {
            return factory.selectFrom(QDailyTotal.dailyTotal).fetch();
          }
        }''', configured=False, extra={
            "app/build.gradle": 'implementation "org.springframework.boot:spring-boot-starter-data-jpa"',
        }))
    assert edge["database"]["tables"] == expected
