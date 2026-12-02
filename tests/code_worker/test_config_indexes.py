from sade_code_worker.scan.compose_config import analyze_compose
from sade_code_worker.scan.spring_boot.analyzer import _database
from sade_code_worker.scan.spring_boot.spring_config import analyze_application_config, _resolve_placeholders


def test_application_config_preserves_profile_and_source_line():
    files = {
        "orders/src/main/resources/application.yml": "spring:\n  application:\n    name: orders\n---\nspring:\n  config:\n    activate:\n      on-profile: prod\n  datasource:\n    url: jdbc:postgresql://db:5432/orders\n",
        "orders/src/main/resources/application-test.properties": "spring.application.name=orders-test\n",
    }
    index = analyze_application_config(files)
    names = [fact for fact in index.facts if fact.key == "spring.application.name"]
    assert [(fact.value, fact.profile, fact.line) for fact in names] == [
        ("orders", None, 3), ("orders-test", "test", 1)
    ]
    datasource = next(fact for fact in index.facts if fact.key == "spring.datasource.url")
    assert datasource.profile == "prod"
    assert datasource.file.endswith("application.yml")


def test_spring_placeholder_default_is_used_when_environment_key_is_absent():
    assert _resolve_placeholders("jdbc:postgresql://${DB_HOST:localhost}:${DB_PORT:5432}/shop", {}) == (
        "jdbc:postgresql://localhost:5432/shop", True)
    assert _resolve_placeholders("${DB_HOST}", {}) == (None, False)


def test_compose_keeps_env_file_separate_from_dotenv_interpolation():
    files = {
        "compose.yaml": """
services:
  orders:
    build: ./orders
    env_file: [./orders.env]
    environment:
      DB_HOST: db
    ports: ["8080:8080"]
  db:
    image: postgres:16
    ports: ["15432:5432"]
""",
        "orders.env": "SPRING_APPLICATION_NAME=orders-service\n",
        ".env": "SECRET_ONLY_FOR_INTERPOLATION=not-container-env\n",
    }
    index = analyze_compose(files)
    orders = index.services["orders"]
    assert orders.build_context == "orders"
    assert orders.environment["DB_HOST"] == "db"
    assert orders.environment["SPRING_APPLICATION_NAME"] == "orders-service"
    assert "SECRET_ONLY_FOR_INTERPOLATION" not in orders.environment
    assert orders.networks == {"default"}
    assert index.services["db"].ports == [(15432, 5432)]


def test_compose_duplicate_alias_is_not_unique_destination():
    files = {"compose.yaml": """
services:
  a:
    networks:
      internal:
        aliases: [db]
  b:
    networks:
      internal:
        aliases: [db]
  caller:
    networks: [internal]
networks:
  internal: {}
"""}
    index = analyze_compose(files)
    assert index.host_candidates("caller", "db") == {"a", "b"}


def test_base_datasource_is_used_when_other_profile_is_inactive():
    files = {
        "app/src/main/resources/application.yaml": "spring:\n  datasource:\n    url: jdbc:postgresql://db.example.invalid:5432/shop\n",
        "app/src/main/resources/application-cds.yaml": "spring:\n  datasource:\n    url: jdbc:h2:mem:cds-training\n",
    }
    nodes, evidence, resolved = _database("app", analyze_application_config(files), analyze_compose(files))
    assert resolved is True
    assert len(nodes) == 1 and nodes[0]["host"] == "db.example.invalid"
    assert any(source["file"] == "app/src/main/resources/application.yaml" for source in evidence)


def test_placeholder_default_selects_profiled_dynamic_datasource():
    files = {
        "app/src/main/resources/application.yaml": "spring:\n  profiles:\n    active: ${SPRING_PROFILES_ACTIVE:dev}\n  datasource:\n    dynamic:\n      primary: master\n",
        "app/src/main/resources/application-dev.yaml": "spring:\n  datasource:\n    dynamic:\n      datasource:\n        master:\n          url: jdbc:postgresql://dev.example.invalid:5432/shop\n",
        "app/src/main/resources/application-prod.yaml": "spring:\n  datasource:\n    dynamic:\n      datasource:\n        master:\n          url: jdbc:postgresql://prod.example.invalid:5432/shop\n",
    }
    nodes, evidence, resolved = _database("app", analyze_application_config(files), analyze_compose(files))
    assert resolved is True
    assert len(nodes) == 1 and nodes[0]["host"] == "dev.example.invalid"
    assert {source["file"] for source in nodes[0]["evidence"]} == {
        "app/src/main/resources/application.yaml", "app/src/main/resources/application-dev.yaml"}


def test_unknown_profile_does_not_hide_explicit_compose_datasource_url():
    files = {
        "app/src/main/resources/application.yaml": "spring:\n  datasource:\n    url: jdbc:postgresql://base.example.invalid:5432/shop\n",
        "app/src/main/resources/application-prod.yaml": "spring:\n  datasource:\n    url: jdbc:postgresql://prod.example.invalid:5432/shop\n",
        "compose.yaml": "services:\n  app:\n    build: ./app\n    environment:\n      SPRING_PROFILES_ACTIVE: ${UNKNOWN_PROFILE}\n      SPRING_DATASOURCE_URL: jdbc:postgresql://compose.example.invalid:5432/shop\n",
    }
    nodes, _, resolved = _database("app", analyze_application_config(files), analyze_compose(files))
    assert resolved is True
    assert len(nodes) == 1 and nodes[0]["host"] == "compose.example.invalid"


def test_unknown_profile_keeps_base_and_profiled_datasources_as_candidates():
    files = {
        "app/src/main/resources/application.yaml": "spring:\n  profiles:\n    active: ${UNKNOWN_PROFILE}\n  datasource:\n    url: jdbc:postgresql://base.example.invalid:5432/shop\n",
        "app/src/main/resources/application-prod.yaml": "spring:\n  datasource:\n    url: jdbc:postgresql://prod.example.invalid:5432/shop\n",
    }
    nodes, evidence, resolved = _database("app", analyze_application_config(files), analyze_compose(files))
    assert {node["host"] for node in nodes} == {"base.example.invalid", "prod.example.invalid"}
    assert resolved is False
    assert any(source["file"].endswith("application.yaml") for source in evidence)


def test_compose_build_arg_picks_the_service_folder_of_a_shared_dockerfile():
    # one Dockerfile in services/ builds every service; the SERVICE build arg says which folder
    compose = ("services:\n"
               "  order-service:\n    build: { context: ./services, args: { SERVICE: order } }\n"
               "    environment:\n      SPRING_DATASOURCE_URL: jdbc:postgresql://order-db:5432/orderdb\n"
               "  user-service:\n    build:\n      context: ./services\n      args: [SERVICE=user]\n"
               "    environment:\n      SPRING_DATASOURCE_URL: jdbc:postgresql://user-db:5432/userdb\n")
    files = {"compose.yaml": compose,
             "services/order/src/main/resources/application.yml": "spring:\n  application:\n    name: order\n",
             "services/user/src/main/resources/application.yml": "spring:\n  application:\n    name: user\n"}
    config, index = analyze_application_config(files), analyze_compose(files)
    for module, host in (("services/order", "order-db"), ("services/user", "user-db")):
        nodes, _, resolved = _database(module, config, index)
        assert resolved is True and [node["host"] for node in nodes] == [host]
    nodes, _, _ = _database("services", config, index)
    assert nodes == []
