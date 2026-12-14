"""Convert one customer OpenAPI document before Mapper reads it."""

import copy
import re
from uuid import UUID

from openapi_spec_validator.shortcuts import get_validator_cls
from openapi_spec_validator.validation.exceptions import DuplicateOperationIDError


_SCHEMA_MAPS = {"properties", "patternProperties", "$defs", "dependentSchemas"}
_SCHEMA_VALUES = {"items", "additionalProperties", "not", "if", "then", "else",
                  "contains", "propertyNames"}
_SCHEMA_LISTS = {"allOf", "anyOf", "oneOf", "prefixItems"}


def _schema(value):
    if not isinstance(value, dict):
        return
    if value.pop("nullable", False):
        declared = value.get("type")
        if not isinstance(declared, str):
            raise ValueError("OpenAPI 3.0 nullable requires an explicit type")
        value["type"] = [declared, "null"]
    for bound in ("Minimum", "Maximum"):
        exclusive, inclusive = "exclusive" + bound, bound.lower()
        flag = value.get(exclusive)
        if isinstance(flag, bool):
            value.pop(exclusive)
            if flag:
                if inclusive not in value:
                    raise ValueError(exclusive + " requires " + inclusive)
                value[exclusive] = value.pop(inclusive)
    if "example" in value:
        if "examples" in value:
            raise ValueError("Schema has both example and examples")
        value["examples"] = [value.pop("example")]
    if value.get("type") == "string" and value.get("format") == "byte":
        value.pop("format")
        value["contentEncoding"] = "base64"
    for key, child in value.items():
        if key in _SCHEMA_MAPS and isinstance(child, dict):
            for entry in child.values():
                _schema(entry)
        elif key in _SCHEMA_VALUES:
            _schema(child)
        elif key in _SCHEMA_LISTS and isinstance(child, list):
            for entry in child:
                _schema(entry)


def _document(value):
    if isinstance(value, list):
        for entry in value:
            _document(entry)
    elif isinstance(value, dict):
        for key, child in value.items():
            if key == "schema":
                _schema(child)
            elif key in {"example", "examples", "default", "enum", "const"} or key.startswith("x-"):
                continue
            else:
                _document(child)


def validate_openapi(document: dict) -> None:
    """Raise the first OpenAPI problem except a repeated operationId: APIs are told apart by method and path (#254)."""
    for error in get_validator_cls(document)(document).iter_errors():
        if not isinstance(error, DuplicateOperationIDError):
            raise error


def convert_uploaded_spec(document: dict, logical_id: str, raw_sha256: str) -> dict:
    """Return a 3.1.0 copy; caller verifies the SHA against stored original bytes."""
    if not isinstance(document, dict) or "x-sade" in document:
        raise ValueError("Customer document must be an object without x-sade")
    UUID(logical_id)
    if not re.fullmatch(r"[0-9a-f]{64}", raw_sha256):
        raise ValueError("Invalid original SHA-256")
    version = document.get("openapi")
    if not isinstance(version, str) or not re.fullmatch(r"3\.[01]\.\d+", version):
        raise ValueError("OpenAPI 3.0.x or 3.1.x is supported")
    validate_openapi(document)
    converted = copy.deepcopy(document)
    if version.startswith("3.0."):
        _document(converted)
        for schema in converted.get("components", {}).get("schemas", {}).values():
            _schema(schema)
    converted["openapi"] = "3.1.0"
    converted["x-sade"] = {"schema_version": "1.0.0", "source_type": "spec",
                           "spec": {"id": logical_id, "sha256": raw_sha256}}
    validate_openapi(converted)
    return converted
