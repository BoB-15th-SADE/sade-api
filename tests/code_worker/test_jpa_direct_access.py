"""Direct JPA and Hibernate execution sites in Spring code flows."""

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts
from sade_code_worker.analysis.sensitive.validation import validate_flow as validate_sensitive_flow


def _edges(java: str, *, extra: dict[str, str] | None = None, configured: bool = True) -> list[dict]:
    files = {"app/src/main/java/x/Users.java": java, **(extra or {})}
    if configured:
        files["app/src/main/resources/application.yml"] = (
            "spring:\n  datasource:\n    url: jdbc:postgresql://db:5432/shop\n")
    artifacts = scan_snapshot(SourceSnapshot(
        "example/shop", "https://github.com/example/shop", "a" * 40, None, files), "jpa-direct")
    validate_artifacts(artifacts)
    validate_sensitive_flow(artifacts["code_flow.json"], [])
    return [edge for edge in artifacts["code_flow.json"]["edges"]
            if edge["kind"] == "database_access"]


def test_entity_manager_persist_tracks_entity_table_and_controller():
    edges = _edges('''package x;
        import jakarta.persistence.EntityManager;
        import jakarta.persistence.Entity;
        import jakarta.persistence.Table;
        @Entity @Table(name="app_users") class User { }
        @RestController class Users {
          private EntityManager em;
          @PostMapping("/users") void save(User user) { em.persist(user); }
        }''')
    assert len(edges) == 1
    edge = edges[0]
    assert edge["entry_api"] == {"method": "POST", "path": "/users"}
    assert edge["database"]["technology"] == "jpa"
    assert edge["database"]["execution"] == {
        "type_name": "jakarta.persistence.EntityManager", "method_name": "persist"}
    assert edge["database"]["operation"] == "write"
    assert edge["database"]["tables"] == [{"name": "app_users"}]
    assert edge["database"]["entity_type"] == "User"


def test_chained_jpql_query_executes_and_resolves_entity_alias():
    edges = _edges('''package x;
        import javax.persistence.EntityManager;
        import javax.persistence.Entity;
        import javax.persistence.Table;
        @Entity(name="Account") @Table(name="accounts") class User { }
        @RestController class Users {
          private EntityManager em;
          @GetMapping("/users") Object all() {
            em.createQuery("SELECT u FROM Account u");
            return em.createQuery("SELECT u FROM Account u").getResultList();
          }
        }''')
    assert len(edges) == 1
    detail = edges[0]["database"]
    assert detail["execution"] == {"type_name": "javax.persistence.Query", "method_name": "getResultList"}
    assert detail["operation"] == "read"
    assert detail["tables"] == [{"name": "accounts"}]
    assert detail["query"] == {"language": "jpql", "statement": "SELECT u FROM Account u"}


def test_jpql_constructor_maps_entity_table():
    edges = _edges('''package x;
        import jakarta.persistence.*;
        @Entity @Table(name="users") class User { }
        @RestController class Users {
          private EntityManager em;
          @GetMapping("/users") Object all() {
            return em.createQuery("SELECT new x.UserView(u.id, u.name) FROM User u").getResultList();
          }
        }''')
    detail = edges[0]["database"]
    assert detail["tables"] == [{"name": "users"}]
    assert detail["statements"] == [{"command": "SELECT", "tables_complete": True,
                                     "tables": [{"name": "users", "access": "read"}]}]


def test_jpql_fetch_join_maps_single_valued_association():
    edges = _edges('''package x;
        import jakarta.persistence.*;
        @Entity @Table(name="users") class User { @ManyToOne Role roles; }
        @Entity @Table(name="roles") class Role { }
        @RestController class Users {
          private EntityManager em;
          @GetMapping("/users") Object all() {
            return em.createQuery("SELECT u FROM User u LEFT JOIN FETCH u.roles").getResultList();
          }
        }''')
    detail = edges[0]["database"]
    assert detail["tables"] == [{"name": "users"}, {"name": "roles"}]
    assert detail["statements"][0] == {"command": "SELECT", "tables_complete": True,
        "tables": [{"name": "users", "access": "read"}, {"name": "roles", "access": "read"}]}


def test_jpql_fetch_join_keeps_unresolved_join_table_incomplete():
    edges = _edges('''package x;
        import jakarta.persistence.*;
        @Entity @Table(name="users") class User { @ManyToMany java.util.Set<Role> roles; }
        @Entity @Table(name="roles") class Role { }
        @RestController class Users {
          private EntityManager em;
          @GetMapping("/users") Object all() {
            return em.createQuery("SELECT u FROM User u LEFT JOIN FETCH u.roles").getResultList();
          }
        }''')
    statement = edges[0]["database"]["statements"][0]
    assert statement["tables"] == [{"name": "users", "access": "read"},
                                    {"name": "roles", "access": "read"}]
    assert statement["tables_complete"] is False


def test_jpql_fetch_join_records_explicit_join_table():
    edges = _edges('''package x;
        import jakarta.persistence.*;
        @Entity @Table(name="users") class User {
          @ManyToMany @JoinTable(name="user_roles") java.util.Set<Role> roles;
        }
        @Entity @Table(name="roles") class Role { }
        @RestController class Users {
          private EntityManager em;
          @GetMapping("/users") Object all() {
            return em.createQuery("SELECT u FROM User u LEFT JOIN FETCH u.roles").getResultList();
          }
        }''')
    detail = edges[0]["database"]
    statement = detail["statements"][0]
    assert statement["tables_complete"] is True
    assert statement["tables"] == [
        {"name": "users", "access": "read"},
        {"name": "roles", "access": "read"},
        {"name": "user_roles", "access": "read"},
    ]
    assert detail["tables"] == [{"name": "users"}, {"name": "roles"}, {"name": "user_roles"}]


def test_local_native_query_execution_and_dynamic_query():
    edges = _edges('''package x;
        import jakarta.persistence.EntityManager;
        import jakarta.persistence.Query;
        @RestController class Users {
          private EntityManager em;
          @DeleteMapping("/users") void clear(String sql) {
            Query q = em.createNativeQuery("DELETE FROM users WHERE id = 42");
            q.executeUpdate();
            Query dynamic = em.createNativeQuery(sql);
            dynamic.executeUpdate();
          }
        }''')
    assert len(edges) == 2
    details = [edge["database"] for edge in edges]
    assert details[0]["tables"] == [{"name": "users"}]
    assert details[0]["query"] == {"language": "sql", "statement": "DELETE FROM users WHERE id = ?"}
    assert details[1]["operation"] == "write"
    assert details[1]["tables"] is None
    assert "query" not in details[1]


def test_hibernate_session_direct_and_orphan_query():
    edges = _edges('''package x;
        import org.hibernate.Session;
        import jakarta.persistence.Entity;
        import jakarta.persistence.Table;
        @Entity @Table(name="users") class User { }
        class Cleanup {
          private Session session;
          void run() {
            session.remove(new User());
            session.createQuery("DELETE FROM User").executeUpdate();
          }
        }''', configured=False)
    assert len(edges) == 2
    assert all("entry_api" not in edge and edge["resolution"] == "unresolved" for edge in edges)
    assert all(edge["database"]["technology"] == "hibernate" for edge in edges)
    assert all(edge["database"]["tables"] == [{"name": "users"}] for edge in edges)


def test_unrelated_methods_and_unexecuted_query_are_ignored():
    edges = _edges('''package x;
        class FakeQuery { int executeUpdate() { return 0; } }
        class FakeManager { FakeQuery createQuery(String s) { return new FakeQuery(); }
          void persist(Object value) { } }
        @RestController class Users {
          private FakeManager manager;
          @GetMapping("/users") void run() {
            manager.persist("x");
            manager.createQuery("DELETE FROM users");
            manager.createQuery("DELETE FROM users").executeUpdate();
          }
        }''')
    assert edges == []


def test_service_method_local_jpql_update_and_entity_find():
    edges = _edges('''package x;
        import jakarta.persistence.EntityManager;
        import jakarta.persistence.Query;
        import jakarta.persistence.Entity;
        import jakarta.persistence.Table;
        @Entity @Table(name="users") class User { }
        @RestController class Users {
          private UserService service;
          @PostMapping("/users") void run() { service.run(); }
        }
        @Service class UserService {
          private EntityManager em;
          void run() {
            em.find(User.class, 1);
            Query q = em.createQuery("UPDATE User u SET u.name = 'secret'");
            q.executeUpdate();
          }
        }''')
    assert len(edges) == 2
    assert all(edge["entry_api"] == {"method": "POST", "path": "/users"} for edge in edges)
    assert [edge["database"]["operation"] for edge in edges] == ["read", "write"]
    assert all(edge["database"]["tables"] == [{"name": "users"}] for edge in edges)
    assert edges[1]["database"]["query"]["statement"] == "UPDATE User u SET u.name = ?"


def test_criteria_query_execution_keeps_unknown_table():
    edges = _edges('''package x;
        import jakarta.persistence.EntityManager;
        @RestController class Users {
          private EntityManager em;
          @GetMapping("/users") Object run(Object criteria) {
            return em.createQuery(criteria).getResultList();
          }
        }''')
    assert len(edges) == 1
    assert edges[0]["database"]["operation"] == "read"
    assert edges[0]["database"]["tables"] is None
    assert "query" not in edges[0]["database"]


def test_mongodb_configuration_is_not_a_jpa_destination():
    edges = _edges('''package x;
        import jakarta.persistence.EntityManager;
        @RestController class Users {
          private EntityManager em;
          @PostMapping("/users") void run(Object value) { em.persist(value); }
        }''', extra={"app/src/main/resources/application.yml":
                    "spring:\n  data:\n    mongodb:\n      uri: mongodb://db:27017/shop\n"}, configured=False)
    assert len(edges) == 1
    assert edges[0]["to"] is None
    assert edges[0]["resolution"] == "unresolved"


def test_named_query_records_execution_without_treating_name_as_sql():
    edges = _edges('''package x;
        import jakarta.persistence.EntityManager;
        @RestController class Users {
          private EntityManager em;
          @GetMapping("/users") Object run() {
            return em.createNamedQuery("User.findAll").getResultList();
          }
        }''')
    assert len(edges) == 1
    assert edges[0]["database"]["operation"] == "read"
    assert edges[0]["database"]["tables"] is None
    assert "query" not in edges[0]["database"]


def test_native_sql_join_records_all_read_tables():
    edges = _edges('''package x;
        import jakarta.persistence.EntityManager;
        @RestController class Users {
          private EntityManager em;
          @GetMapping("/users") Object all() {
            return em.createNativeQuery("SELECT * FROM users u JOIN orders o ON o.user_id = u.id").getResultList();
          }
        }''')
    detail = edges[0]["database"]
    assert detail["tables"] == [{"name": "users"}, {"name": "orders"}]
    assert detail["statements"][0]["command"] == "SELECT"
    assert detail["statements"][0]["tables_complete"] is True


def test_jpql_entity_join_maps_each_physical_table():
    edges = _edges('''package x;
        import jakarta.persistence.EntityManager;
        import jakarta.persistence.Entity;
        import jakarta.persistence.Table;
        @Entity @Table(name="app_users") class User { }
        @Entity @Table(name="purchase_orders") class Order { }
        @RestController class Users {
          private EntityManager em;
          @GetMapping("/users") Object all() {
            return em.createQuery("SELECT u FROM User u JOIN Order o ON o.userId = u.id").getResultList();
          }
        }''')
    detail = edges[0]["database"]
    assert detail["tables"] == [{"name": "app_users"}, {"name": "purchase_orders"}]
    assert detail["statements"] == [{
        "command": "SELECT", "tables_complete": True,
        "tables": [{"name": "app_users", "access": "read"},
                   {"name": "purchase_orders", "access": "read"}],
    }]


def test_jpql_association_join_does_not_claim_complete_table_list():
    edges = _edges('''package x;
        import jakarta.persistence.EntityManager;
        import jakarta.persistence.Entity;
        import jakarta.persistence.Table;
        @Entity @Table(name="app_users") class User { }
        @RestController class Users {
          private EntityManager em;
          @GetMapping("/users") Object all() {
            return em.createQuery("SELECT u FROM User u JOIN u.orders o").getResultList();
          }
        }''')
    detail = edges[0]["database"]
    assert detail["tables"] is None
    assert detail["statements"][0]["tables_complete"] is False
    assert detail["statements"][0]["tables"] == [{"name": "app_users", "access": "read"}]
    assert detail["statements"][0]["tables_incomplete_reason"] == "unresolved_mapping"


ENTITIES = '''package x;
    import jakarta.persistence.*;
    @Entity @Table(name="users") class User {
      @Id Long id; String name; @ManyToOne Team team; @Embedded Address address; @OneToMany java.util.List<Order> orders;
    }
    @Entity @Table(name="teams") class Team { @Id Long id; String name; @ManyToOne Org org; }
    @Entity @Table(name="orgs") class Org { @Id Long id; String name; }
    @Entity @Table(name="orders") class Order { @Id Long id; }
    @Embeddable class Address { String city; }
    @RestController class Users {
      private EntityManager em;
      @GetMapping("/users") Object all() { return em.createQuery("%s").getResultList(); }
    }'''


@pytest.mark.parametrize(("jpql", "tables", "complete"), [
    # a path through a to-one association joins its table without a JOIN clause
    ("SELECT u FROM User u WHERE u.team.name = :n", ["users", "teams"], True),
    ("SELECT u FROM User u WHERE u.team.org.name = :n", ["users", "teams", "orgs"], True),
    ("SELECT u.team FROM User u", ["users", "teams"], True),
    # the foreign key, an embedded value and a plain field stay in the entity's own table
    ("SELECT u FROM User u WHERE u.team.id = :id", ["users"], True),
    ("SELECT u FROM User u WHERE u.address.city = :c", ["users"], True),
    ("SELECT u.name FROM User u WHERE u.team = :t", ["users"], True),
    # a path the reader cannot follow is not claimed complete
    ("SELECT u FROM User u WHERE u.missing.name = :n", ["users"], False),
])
def test_jpql_path_expressions_join_associated_tables(jpql, tables, complete):
    statement = _edges(ENTITIES % jpql)[0]["database"]["statements"][0]
    assert [table["name"] for table in statement["tables"]] == tables
    assert statement["tables_complete"] is complete
