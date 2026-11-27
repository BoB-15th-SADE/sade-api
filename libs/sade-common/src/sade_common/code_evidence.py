"""Identity and exact deployment/build matching for the CodeScan evidence contract."""

from hashlib import sha256
import json
import re
from typing import Literal


SCHEMA_VERSION = "code-evidence-v1"
CONDITION_FIELDS = ("params", "headers", "consumes", "produces")
BuildMatch = Literal["matched", "source_mismatch", "build_mismatch", "build_unverified"]


def deployment_scope(environment_id: str, service_id: str) -> tuple[str, str]:
    """Use catalog identifiers, never display names or a default environment."""
    for value in (environment_id, service_id):
        if not isinstance(value, str) or not value or value != value.strip():
            raise ValueError("explicit environment and service identifiers required")
    return environment_id, service_id


def definition_id(
    repository_id: str,
    module: str,
    handler: str,
    method: str,
    path_expression: str,
    conditions: dict[str, list[str]],
) -> str:
    """Identify a declared mapping variant independently of a deployment or commit.

    Pass the effective declared Spring conditions after combining type and method
    annotations. Individual condition expressions are opaque and case-preserving.
    """
    parts = (repository_id, module, handler, method, path_expression)
    if any(not isinstance(part, str) or not part or part != part.strip() for part in parts):
        raise ValueError("definition identity requires nonempty canonical fields")
    if method != "*" and not re.fullmatch(r"[A-Z]+", method):
        raise ValueError("invalid HTTP method")
    if set(conditions) != set(CONDITION_FIELDS):
        raise ValueError("all four mapping condition dimensions must be explicit")
    normalized = {}
    for name in CONDITION_FIELDS:
        items = conditions[name]
        if not isinstance(items, list) or any(not isinstance(item, str) or not item.strip() for item in items):
            raise ValueError("mapping conditions must be lists of nonempty expressions")
        normalized[name] = sorted(set(items))
    encoded = json.dumps(["api-definition-v1", *parts, normalized], ensure_ascii=True, sort_keys=True,
                         separators=(",", ":")).encode("ascii")
    return "ad1:" + sha256(encoded).hexdigest()


def match_build(analysis: dict, deployment: dict) -> BuildMatch:
    """Match module source and at least one independently recorded build identifier.

    A shared matching digest cannot override a conflicting supplied build ID, or
    vice versa. Missing or malformed inputs never qualify as deployment evidence.
    """
    for field in ("repository_id", "commit", "module"):
        left, right = analysis.get(field), deployment.get(field)
        if not isinstance(left, str) or not left.strip() or not isinstance(right, str) or not right.strip():
            return "build_unverified"
        if left != right:
            return "source_mismatch"
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", analysis["commit"]):
        return "build_unverified"
    confirmed = False
    for field in ("build_id", "artifact_sha256"):
        left, right = analysis.get(field), deployment.get(field)
        for value in (left, right):
            if value is not None and (not isinstance(value, str) or not value or value != value.strip()
                                      or (field == "artifact_sha256" and not re.fullmatch(r"[0-9a-f]{64}", value))):
                return "build_unverified"
        if left is not None and right is not None:
            if left != right:
                return "build_mismatch"
            confirmed = True
    return "matched" if confirmed else "build_unverified"
