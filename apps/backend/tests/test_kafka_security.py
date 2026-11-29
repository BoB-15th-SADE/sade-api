"""Kafka TLS and SASL (docs/kafka-tls-sasl-plan.md): settings are saved, secret values never are. They go to files
vector reads by path or through its secret backend, and no generated file, saved config or error holds them.
All values are made up."""
import os
from pathlib import Path

import pytest

from sade_backend.services import kafka_check, kafka_security, stream_source

BASE = {"bootstrap_servers": "kafka:9094", "topics": "app-logs", "group_id": "sade"}
PASSWORD = 'fake-pw "7731"'
CA = "-----BEGIN CERTIFICATE-----\nFAKECA7731\n-----END CERTIFICATE-----"
SASL_SSL = {**BASE, "security_protocol": "sasl_ssl", "sasl_mechanism": "scram-sha-256", "sasl_username": "sade",
            "sasl_password": PASSWORD, "ssl_ca_pem": CA}


@pytest.fixture(autouse=True)
def secrets_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(kafka_security, "SECRETS_DIR", str(tmp_path / "secrets"))
    return tmp_path / "secrets"


def connect(body):
    """What PUT /stream/kafka/connection does once the check passed."""
    conf = stream_source.validate("kafka", body)
    new, clear = kafka_security.incoming(body)
    kafka_security.require(conf, kafka_security.effective(conf, new, clear))
    flags = kafka_security.save(conf, new, clear)
    if flags:
        conf["secrets"] = flags
    return conf


def test_plaintext_adds_nothing_so_saved_connections_stay_the_same():
    conf = stream_source.validate("kafka", BASE)
    assert set(conf) == {"bootstrap_servers", "topics", "group_id", "auto_offset_reset"}
    assert kafka_security.vector_yaml(conf) == ""
    assert kafka_check._client_conf(conf, {})["security.protocol"] == "plaintext"


def test_secrets_go_to_files_and_only_flags_to_the_config(secrets_dir):
    conf = connect(SASL_SSL)
    assert conf["security_protocol"] == "SASL_SSL" and conf["sasl_mechanism"] == "SCRAM-SHA-256"
    assert conf["secrets"] == {"sasl_password": True, "ssl_ca_pem": True}
    assert PASSWORD not in repr(conf) and "FAKECA7731" not in repr(conf)
    assert (secrets_dir / "sasl_password").read_text() == PASSWORD
    assert os.stat(secrets_dir).st_mode & 0o777 == 0o700
    assert os.stat(secrets_dir / "sasl_password").st_mode & 0o777 == 0o600


def test_vector_gets_paths_and_secret_references_only(tmp_path):
    conf = connect(SASL_SSL)
    out = tmp_path / "vector-mapping"
    out.mkdir()
    stream_source.write_files("kafka", conf, "preview", None, str(out))
    text = "".join(p.read_text() for p in out.rglob("*.yaml"))
    assert PASSWORD not in text and "FAKECA7731" not in text
    source = (out / "sources" / "kafka.yaml").read_text()
    assert 'password: "SECRET[kafka_secrets.sasl_password]"' in source
    assert "ca_file: /etc/vector-kafka-secrets/ca.pem" in source and "mechanism: SCRAM-SHA-256" in source
    assert "type: directory" in (out / "kafka_secrets.yaml").read_text()
    # back to plaintext: the files and the secret backend go
    plain = connect(BASE)
    stream_source.write_files("kafka", plain, "preview", None, str(out))
    assert not (out / "kafka_secrets.yaml").exists()
    assert kafka_security.stored() == {}


def test_an_empty_secret_keeps_the_saved_one_and_clear_removes_it():
    connect(SASL_SSL)
    again = {**SASL_SSL, "sasl_password": "", "ssl_ca_pem": ""}
    conf = connect(again)
    assert conf["secrets"] == {"sasl_password": True, "ssl_ca_pem": True}
    conf = connect({**again, "clear_secrets": ["ssl_ca_pem"]})
    assert conf["secrets"] == {"sasl_password": True}
    # no CA uploaded: the system CAs
    assert "ca_file: /etc/ssl/certs/ca-certificates.crt" in kafka_security.vector_yaml(conf)
    assert kafka_check._client_conf(conf)["ssl.ca.location"] == "probe"


def test_the_check_uses_the_same_settings_as_vector():
    conf = connect({**SASL_SSL, "ssl_verify_hostname": False})
    client = kafka_check._client_conf(conf)
    assert client["security.protocol"] == "sasl_ssl" and client["sasl.mechanism"] == "SCRAM-SHA-256"
    assert client["sasl.password"] == PASSWORD and client["ssl.ca.pem"].startswith("-----BEGIN")
    assert client["ssl.endpoint.identification.algorithm"] == "none"
    assert "verify_hostname: false" in kafka_security.vector_yaml(conf)


def test_mtls_key_password_goes_through_the_secret_backend():
    body = {**BASE, "security_protocol": "SSL", "ssl_cert_pem": "-----BEGIN CERTIFICATE-----\nC", "ssl_key_pem": "-----BEGIN PRIVATE KEY-----\nK",
            "ssl_key_password": "fake-kp"}
    conf = connect(body)
    text = kafka_security.vector_yaml(conf)
    assert "crt_file: /etc/vector-kafka-secrets/client.crt" in text and "key_file: /etc/vector-kafka-secrets/client.key" in text
    assert 'key_pass: "SECRET[kafka_secrets.ssl_key_password]"' in text and "fake-kp" not in text
    assert kafka_security.needs_backend(conf)


@pytest.mark.parametrize("body", [
    {"security_protocol": "GSSAPI"},
    {"security_protocol": "SASL_SSL", "sasl_username": "sade", "sasl_mechanism": "OAUTHBEARER"},
    {"security_protocol": "SASL_SSL", "sasl_password": "x"},
])
def test_unsupported_or_incomplete_settings_are_refused(body):
    with pytest.raises(stream_source.SourceError):
        stream_source.validate("kafka", {**BASE, **body})


def test_missing_secrets_are_refused_without_quoting_values():
    conf = stream_source.validate("kafka", {**BASE, "security_protocol": "SASL_SSL", "sasl_username": "sade"})
    with pytest.raises(kafka_security.SecurityError, match="password"):
        kafka_security.require(conf, {})
    with pytest.raises(kafka_security.SecurityError) as error:
        kafka_security.incoming({"ssl_ca_pem": "not-a-pem-7731"})
    assert "7731" not in str(error.value)
    ssl = stream_source.validate("kafka", {**BASE, "security_protocol": "SSL"})
    with pytest.raises(kafka_security.SecurityError):
        kafka_security.require(ssl, {"ssl_cert_pem": "-----BEGIN CERTIFICATE-----"})


def test_remove_all_leaves_no_secret_file(secrets_dir):
    connect(SASL_SSL)
    kafka_security.remove_all()
    assert not [p for p in Path(secrets_dir).iterdir() if not p.name.startswith(".")]


def test_explain_names_the_failure_without_values():
    assert "SASL authentication failed" in kafka_check._explain(Exception(
        "SASL authentication error: Authentication failed during authentication due to invalid credentials"))
    assert "TLS handshake failed" in kafka_check._explain(Exception("SSL handshake failed: certificate verify failed"))
    assert "SADE_EXTRA_HOSTS" in kafka_check._explain(Exception(
        "KafkaError{code=_RESOLVE,val=-193,str=\"Failed to resolve 'kafka1.corp:9092': Name or service not known\"}"))


def test_a_broker_name_not_found_points_at_extra_hosts(monkeypatch):
    monkeypatch.setattr(stream_source, "reach", lambda servers: [
        {"server": s, "ok": False, "error": "Host name not found"} for s in servers])
    out = kafka_check.check({"bootstrap_servers": ["kafka1.corp:9092"], "topics": [], "group_id": "g",
                             "auto_offset_reset": "earliest", "security_protocol": "plaintext"})
    assert out["problems"] == ["No broker address answers.", kafka_check.NAME_HINT]
    monkeypatch.setattr(stream_source, "reach", lambda servers: [
        {"server": s, "ok": False, "error": "No answer within 3 s"} for s in servers])
    assert kafka_check.check({"bootstrap_servers": ["10.0.0.5:9092"], "topics": [], "group_id": "g",
                              "auto_offset_reset": "earliest"})["problems"] == ["No broker address answers."]


def test_saved_secrets_go_only_to_the_brokers_they_were_saved_for():
    saved = connect(SASL_SSL)
    without = {k: v for k, v in SASL_SSL.items() if k not in ("sasl_password", "ssl_ca_pem")}
    same = stream_source.validate("kafka", without)
    assert kafka_security.same_target(saved, same)
    assert kafka_security.effective(same, {}, set())["sasl_password"] == PASSWORD
    for change in ({"bootstrap_servers": "evil.example:9094"}, {"sasl_username": "other"},
                   {"sasl_mechanism": "plain", "security_protocol": "sasl_plaintext"}):
        other = stream_source.validate("kafka", {**without, **change})
        assert not kafka_security.same_target(saved, other)
        with pytest.raises(kafka_security.SecurityError):
            kafka_security.require(other, kafka_security.effective(other, {}, set(), reuse_saved=False))
    assert not kafka_security.same_target(None, same)


def test_a_dollar_in_the_user_name_is_not_an_environment_variable_for_vector():
    name = "$" + "{CLICKHOUSE_PASSWORD}"
    conf = stream_source.validate("kafka", {**SASL_SSL, "sasl_username": name})
    assert f'username: "${name}"' in kafka_security.vector_yaml(conf)
