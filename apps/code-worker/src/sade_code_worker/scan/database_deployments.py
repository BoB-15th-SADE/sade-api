"""Read safe database destination facts from the existing CD build report."""

import ipaddress
import re
from pathlib import PurePosixPath


_CONNECTION_ID = re.compile(r"[A-Za-z0-9_./@-]{1,350}:[1-9][0-9]*:[1-9][0-9]*")
_DATABASE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
_SYSTEMS = {"postgresql", "mysql", "mariadb", "mongodb", "sqlserver", "oracle", "cockroachdb", "redis"}
_FIELDS = ("system", "host", "port", "database")


def _host(value):
    if not isinstance(value, str):
        return False
    if _HOST.fullmatch(value):
        return True
    try:
        return ipaddress.IPv6Address(value).scope_id is None
    except ValueError:
        return False


def valid_database_connections(rows):
    if not isinstance(rows, list) or len(rows) > 256:
        return False
    identities = set()
    for row in rows:
        if not isinstance(row, dict) or row.keys() != {"connection_id", *_FIELDS}:
            return False
        identity = row["connection_id"]
        if not isinstance(identity, str) or not _CONNECTION_ID.fullmatch(identity):
            return False
        path = PurePosixPath(identity.rsplit(":", 2)[0])
        if path.is_absolute() or ".." in path.parts or identity in identities:
            return False
        identities.add(identity)
        system, host, port, database = (row[k] for k in _FIELDS)
        if (not any(value is not None for value in (system, host, port, database))
                or system is not None and (not isinstance(system, str) or system not in _SYSTEMS)
                or host is not None and not _host(host)
                or port is not None and (type(port) is not int or not 1 <= port <= 65535)
                or database is not None and (not isinstance(database, str) or not _DATABASE.fullmatch(database))):
            return False
    return True


def read_database_deployments(snapshot):
    """Only verified workflow material for this exact scanned revision can contribute."""
    from sade_code_worker.scan.build_reports import BUILD_EVIDENCE_FILE, DEPLOY_PATH, MAX_REPORTS, _parse, _revision_match

    reports = sorted(path for path in snapshot.files if DEPLOY_PATH.match(path)
                     and PurePosixPath(path).name == BUILD_EVIDENCE_FILE and path not in snapshot.blob_shas)
    if len(reports) > MAX_REPORTS:
        return {}  # Do not choose a winner when conflicting input may lie beyond the bound.
    facts = {}
    ambiguous = set()
    for path in reports:
        try:
            report = _parse(snapshot.files[path])
        except (ValueError, RecursionError):
            continue
        if _revision_match(report["build"].get("revision"), snapshot.commit) != "match":
            continue
        capture = report.get("capture", {})
        for db in capture.get("database_connections", []):
            key = (report["service"], capture["environment"], capture["deployment_version"], db["connection_id"])
            value = {k: db[k] for k in _FIELDS}
            if key in facts and facts[key][0] != value:
                ambiguous.add(key)
            facts.setdefault(key, (value, {"file": path, "line": 1}))
    return {key: value for key, value in facts.items() if key not in ambiguous}


def compose_deployment(settings):
    """Use explicit resource attributes from the selected Compose service."""
    if settings is None or settings.compose is None:
        return None
    raw = settings.compose.environment.get("OTEL_RESOURCE_ATTRIBUTES")
    if not raw or "${" in raw:
        return None
    attributes = {}
    for part in raw.split(","):
        key, sep, value = part.partition("=")
        key, value = key.strip(), value.strip()
        if not sep or key in attributes:
            return None
        attributes[key] = value
    declared_name = settings.compose.environment.get("OTEL_SERVICE_NAME") or attributes.get("service.name")
    if declared_name is not None and declared_name != settings.name:
        return None
    environment = attributes.get("deployment.environment.name")
    version = attributes.get("service.version")
    return (environment, version) if environment and version else None
