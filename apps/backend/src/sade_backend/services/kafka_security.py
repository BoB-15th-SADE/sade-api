"""Kafka TLS and SASL.

Settings (protocol, SASL mechanism and user name, host name check) are saved in ops.log_source.config with the other
connection settings. Secret values (SASL password, PEM files, key password) never are: backend writes each to its own
file in a volume only backend and vector mount, and the config keeps only which ones are set (`secrets`).
Vector reads the PEM files by path and the passwords through a secret backend (SECRET[kafka_secrets.<name>]), so no
generated vector file holds a secret value. Nothing here logs, returns or puts a secret value in an error.
"""
import os
from pathlib import Path

PROTOCOLS = ("PLAINTEXT", "SSL", "SASL_PLAINTEXT", "SASL_SSL")
MECHANISMS = ("PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512")
DEFAULT_MECHANISM = "SCRAM-SHA-512"
# Secret name in the API → file name in the secrets volume (also the key vector asks its secret backend for).
SECRETS = {
    "sasl_password": "sasl_password",
    "ssl_ca_pem": "ca.pem",
    "ssl_cert_pem": "client.crt",
    "ssl_key_pem": "client.key",
    "ssl_key_password": "ssl_key_password",
}
SASL_SECRETS = ("sasl_password",)
TLS_SECRETS = ("ssl_ca_pem", "ssl_cert_pem", "ssl_key_pem", "ssl_key_password")
PEM_SECRETS = ("ssl_ca_pem", "ssl_cert_pem", "ssl_key_pem")
MAX_PEM = 64 * 1024
MAX_TEXT = 1024

# backend writes here; vector mounts the same volume read-only at VECTOR_DIR (compose.yaml kafka-secrets).
SECRETS_DIR = os.environ.get("SADE_KAFKA_SECRETS_DIR", "/var/lib/sade/kafka-secrets")
VECTOR_DIR = "/etc/vector-kafka-secrets"
VECTOR_BACKEND = "kafka_secrets"
# Declares the secret backend; written at the root of the generated vector config only while a password is used.
BACKEND_FILE = Path("kafka_secrets.yaml")
# CA bundle of the vector image, used when no CA is uploaded (librdkafka in vector has no system default).
SYSTEM_CA = "/etc/ssl/certs/ca-certificates.crt"


class SecurityError(ValueError):
    pass


def protocol(conf: dict) -> str:
    return conf.get("security_protocol") or "PLAINTEXT"


def uses_sasl(conf: dict) -> bool:
    return protocol(conf).startswith("SASL_")


def uses_tls(conf: dict) -> bool:
    return protocol(conf) in ("SSL", "SASL_SSL")


def used(conf: dict) -> tuple[str, ...]:
    """Secret names the connection's protocol uses."""
    return (SASL_SECRETS if uses_sasl(conf) else ()) + (TLS_SECRETS if uses_tls(conf) else ())


def _plain(value, what: str, limit: int = MAX_TEXT) -> str:
    text = str(value or "").strip()
    if len(text) > limit or any(ord(c) < 32 for c in text):
        raise SecurityError(f"{what} is too long or has control characters.")
    return text


def settings(conf: dict) -> dict:
    """Security settings to keep in the saved config. Plaintext adds nothing, so connections saved before this
    feature compare equal and stay live."""
    proto = str(conf.get("security_protocol") or "PLAINTEXT").strip().upper()
    if proto not in PROTOCOLS:
        raise SecurityError("Security protocol must be PLAINTEXT, SSL, SASL_PLAINTEXT or SASL_SSL.")
    if proto == "PLAINTEXT":
        return {}
    out: dict = {"security_protocol": proto}
    if proto.startswith("SASL_"):
        mechanism = str(conf.get("sasl_mechanism") or DEFAULT_MECHANISM).strip().upper()
        if mechanism not in MECHANISMS:
            raise SecurityError("SASL mechanism must be PLAIN, SCRAM-SHA-256 or SCRAM-SHA-512.")
        username = _plain(conf.get("sasl_username"), "SASL user name", 256)
        if not username:
            raise SecurityError("Enter the SASL user name.")
        out.update({"sasl_mechanism": mechanism, "sasl_username": username})
    if proto in ("SSL", "SASL_SSL"):
        verify = conf.get("ssl_verify_hostname", True)
        if not isinstance(verify, bool):
            raise SecurityError("ssl_verify_hostname must be true or false.")
        out["ssl_verify_hostname"] = verify
    return out


def incoming(body: dict) -> tuple[dict, set]:
    """Secrets sent with a request ({name: value}, empty values left out: they keep what is saved) and the names to
    clear. Errors never quote a value."""
    new: dict = {}
    for name in SECRETS:
        value = body.get(name)
        if value is None or (isinstance(value, str) and not value.strip()):
            continue
        if not isinstance(value, str):
            raise SecurityError(f"{name} must be text.")
        if name in PEM_SECRETS:
            if len(value) > MAX_PEM or "-----BEGIN " not in value:
                raise SecurityError(f"{name} must be a PEM file (-----BEGIN ...).")
            new[name] = value.strip() + "\n"
        else:
            if len(value) > MAX_TEXT or "\n" in value or "\r" in value:
                raise SecurityError(f"{name} is too long or has line breaks.")
            new[name] = value
    clear = body.get("clear_secrets") or []
    if not isinstance(clear, list) or not all(c in SECRETS for c in clear):
        raise SecurityError("clear_secrets must list secret names.")
    return new, set(clear)


def _dir() -> Path:
    return Path(SECRETS_DIR)


def stored(conf: dict | None = None) -> dict:
    """Saved secrets ({name: value}); only those the protocol of `conf` uses when given."""
    names = used(conf) if conf is not None else tuple(SECRETS)
    out = {}
    for name in names:
        path = _dir() / SECRETS[name]
        if path.is_file():
            out[name] = path.read_text(encoding="utf-8")
    return out


def same_target(saved: dict | None, conf: dict) -> bool:
    """Whether `conf` sends to the brokers, with the protocol and SASL identity, the saved secrets were entered for.
    Saved secrets are reused only then: otherwise a request naming another broker would receive the saved password."""
    if not saved:
        return False
    keys = ("security_protocol", "sasl_mechanism", "sasl_username")
    return (sorted(saved.get("bootstrap_servers") or []) == sorted(conf.get("bootstrap_servers") or [])
            and all(saved.get(k) == conf.get(k) for k in keys))


def effective(conf: dict, new: dict, clear: set, reuse_saved: bool = True) -> dict:
    """What a connection with these settings would use: saved secrets (only when reuse_saved), less the cleared ones,
    with the new ones on top."""
    out = {k: v for k, v in stored(conf).items() if k not in clear} if reuse_saved else {}
    out.update({k: v for k, v in new.items() if k in used(conf)})
    return out


def require(conf: dict, secrets: dict) -> None:
    if uses_sasl(conf) and not secrets.get("sasl_password"):
        raise SecurityError("Enter the SASL password.")
    if uses_tls(conf) and bool(secrets.get("ssl_cert_pem")) != bool(secrets.get("ssl_key_pem")):
        raise SecurityError("A client certificate needs its key, and a key needs its certificate.")


def flags(secrets: dict) -> dict:
    return {name: True for name in sorted(secrets)}


def save(conf: dict, new: dict, clear: set) -> dict:
    """Write the new secrets, remove cleared ones and those the protocol no longer uses. Returns the flags to keep in
    the config. Directory 0700, files 0600 (backend and vector run as root)."""
    directory = _dir()
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    keep = used(conf)
    for name, file_name in SECRETS.items():
        path = directory / file_name
        if name in new and name in keep:
            tmp = directory / f".{file_name}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as out:
                out.write(new[name])
            os.replace(tmp, path)
        elif (name in clear or name not in keep) and path.exists():
            path.unlink()
    return flags(stored(conf))


def remove_all() -> None:
    for file_name in SECRETS.values():
        path = _dir() / file_name
        if path.exists():
            path.unlink()


# ── clients ──

def librdkafka(conf: dict, secrets: dict) -> dict:
    """librdkafka settings for the connection check (confluent-kafka), the same ones vector applies."""
    out = {"security.protocol": protocol(conf).lower()}
    if uses_sasl(conf):
        out.update({"sasl.mechanism": conf.get("sasl_mechanism") or DEFAULT_MECHANISM,
                    "sasl.username": conf.get("sasl_username") or "",
                    "sasl.password": secrets.get("sasl_password") or ""})
    if uses_tls(conf):
        if secrets.get("ssl_ca_pem"):
            out["ssl.ca.pem"] = secrets["ssl_ca_pem"]
        else:
            out["ssl.ca.location"] = "probe"  # the system CAs; the wheel's librdkafka has none by default
        if secrets.get("ssl_cert_pem") and secrets.get("ssl_key_pem"):
            out["ssl.certificate.pem"] = secrets["ssl_cert_pem"]
            out["ssl.key.pem"] = secrets["ssl_key_pem"]
            if secrets.get("ssl_key_password"):
                out["ssl.key.password"] = secrets["ssl_key_password"]
        out["ssl.endpoint.identification.algorithm"] = "https" if conf.get("ssl_verify_hostname", True) else "none"
    return out


def _q(value: str) -> str:
    # Vector replaces ${VAR} anywhere in its config files, quoted or not; $$ keeps a typed $ (log_mapping does the same).
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "$$") + '"'


def _secret(name: str) -> str:
    return _q(f"SECRET[{VECTOR_BACKEND}.{SECRETS[name]}]")


def vector_yaml(conf: dict) -> str:
    """`tls` and `sasl` of the vector kafka source. Vector picks security.protocol from which of the two is enabled.
    Flags in `secrets` say which files exist; PEM files go by path, passwords through the secret backend."""
    have = conf.get("secrets") or {}
    lines = []
    if uses_tls(conf):
        lines += ["tls:", "  enabled: true",
                  f"  ca_file: {VECTOR_DIR}/{SECRETS['ssl_ca_pem']}" if have.get("ssl_ca_pem") else f"  ca_file: {SYSTEM_CA}"]
        if have.get("ssl_cert_pem") and have.get("ssl_key_pem"):
            lines += [f"  crt_file: {VECTOR_DIR}/{SECRETS['ssl_cert_pem']}", f"  key_file: {VECTOR_DIR}/{SECRETS['ssl_key_pem']}"]
            if have.get("ssl_key_password"):
                lines.append(f"  key_pass: {_secret('ssl_key_password')}")
        lines.append(f"  verify_hostname: {'true' if conf.get('ssl_verify_hostname', True) else 'false'}")
    if uses_sasl(conf):
        lines += ["sasl:", "  enabled: true",
                  f"  mechanism: {conf.get('sasl_mechanism') or DEFAULT_MECHANISM}",
                  f"  username: {_q(conf.get('sasl_username') or '')}",
                  f"  password: {_secret('sasl_password')}"]
    return "".join(line + "\n" for line in lines)


def needs_backend(conf: dict) -> bool:
    have = conf.get("secrets") or {}
    return (uses_sasl(conf) and bool(have.get("sasl_password"))) or (
        uses_tls(conf) and bool(have.get("ssl_key_password")) and bool(have.get("ssl_key_pem")))


def backend_yaml() -> str:
    return ("# Generated by backend: vector reads Kafka passwords from files, by name. Do not edit.\n"
            "secret:\n"
            f"  {VECTOR_BACKEND}:\n"
            "    type: directory\n"
            f"    path: {VECTOR_DIR}\n")
