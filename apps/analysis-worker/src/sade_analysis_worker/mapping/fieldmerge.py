"""Merging field rows from code and customer spec (mapping_rules.md chapters 5, 6, 7)."""

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from sade_common.fields import Flattened, field_key, field_name

MERGED_SOURCES = ("code", "spec")


@dataclass(frozen=True)
class SourceFields:
    flattened: Flattened
    sensitive: Sequence[Mapping[str, Any]]  # sensitive_result items already filtered to this API


def source_fields(flattened, sensitive):
    """Keep positive judgments even for a schema root absent in legacy rows.

    The classifier's typed API/field projection is authoritative for labels.
    Extra rows have unknown type and cannot establish a schema mismatch.
    """
    rows = list(flattened.rows)
    known = {field_key(row) for row in rows}
    comparable = flattened.comparable
    for item in sensitive or ():
        key = _item_key(item)
        if not item.get("labels") or key in known:
            continue
        known.add(key)
        comparable = False
        direction, part, path, status, mime = key
        rows.append(dict(direction=direction, part=part, field_path=list(path),
            status_code=status, mime_type=mime, name=field_name(path) or "$", type="unknown"))
    return SourceFields(Flattened(rows, comparable), sensitive)


def _item_key(item: Mapping[str, Any]) -> tuple:
    return (item.get("direction"), item.get("part"), tuple(item.get("field_path") or ()), item.get("status_code"), item.get("mime_type"))


def _labels_by_key(source: SourceFields) -> dict[tuple, tuple[set[str], bool]]:
    found: dict[tuple, tuple[set[str], bool]] = {}
    for item in source.sensitive:
        labels, matched = found.get(_item_key(item), (set(), False))
        found[_item_key(item)] = (labels | set(item.get("labels") or []), matched or bool(item.get("field_matched")))
    return found


def _mime_groups(rows: Sequence[Mapping[str, Any]]) -> dict[tuple, set]:
    groups: dict[tuple, set] = {}
    for row in rows:
        groups.setdefault((row["direction"], row["part"], row["status_code"]), set()).add(row["mime_type"])
    return groups


def _fill_unknown_mime(rows, other_rows) -> dict[int, str]:
    """Row index -> mime type to use, for rows whose mime type is null and the other side has exactly one."""
    other = _mime_groups(other_rows)
    filled = {}
    for index, row in enumerate(rows):
        if row["mime_type"] is not None:
            continue
        candidates = other.get((row["direction"], row["part"], row["status_code"]), set())
        if len(candidates) == 1 and None not in candidates:
            filled[index] = next(iter(candidates))
    return filled


def merge_fields(code: SourceFields | None, spec: SourceFields | None, compare: bool,
                 log_query_names: set[str] | None = None,
                 log_body_fields: Mapping[tuple, str] | None = None,
                 log_body_labels: Mapping[tuple, set[str]] | None = None) -> tuple[list[dict], list[dict] | None]:
    """Result `sade.fields` and `sade.mismatch` for one API.

    `compare` is False when the API is under a partial scan issue. Mismatch is only computed when
    both code and spec are present and both resolved their fields; otherwise it is None.
    `log_body_labels`: field_path -> types the logs detected by that body key's name.
    """
    sources = {name: s for name, s in (("code", code), ("spec", spec)) if s is not None}
    filled: dict[str, dict[int, str]] = {name: {} for name in sources}
    if code and spec:
        filled["code"] = _fill_unknown_mime(code.flattened.rows, spec.flattened.rows)
        filled["spec"] = _fill_unknown_mime(spec.flattened.rows, code.flattened.rows)

    merged: dict[tuple, dict] = {}
    types: dict[tuple, dict[str, str]] = {}
    for name in MERGED_SOURCES:
        source = sources.get(name)
        if source is None:
            continue
        labels = _labels_by_key(source)
        for index, row in enumerate(source.flattened.rows):
            own_key = field_key(row)
            mime = filled[name].get(index, row["mime_type"])
            key = (*own_key[:4], mime)
            if key not in merged:
                merged[key] = {
                    "direction": row["direction"],
                    "part": row["part"],
                    "field_path": list(row["field_path"]),
                    "name": row["name"],
                    "type": row["type"],
                    "status_code": row["status_code"],
                    "mime_type": mime,
                    "sensitive": {"labels": set(), "field_matched": False, "value_matched": False},
                    "in": {"code": False, "spec": False, "log": False},
                    "sensitive_from": {"code": False, "spec": False, "log": False},
                }
            field = merged[key]
            field["in"][name] = True
            types.setdefault(key, {}).setdefault(name, row["type"])
            row_labels, matched = labels.get(own_key, (set(), False))
            if row_labels:
                field["sensitive"]["labels"] |= row_labels
                field["sensitive_from"][name] = True
            field["sensitive"]["field_matched"] |= matched

    # A URL records parameter names, never their values or types. Reuse declared rows when possible.
    for name in sorted(log_query_names or ()):
        key = ("request", "query", (name,), None, None)
        if key not in merged:
            merged[key] = {
                "direction": "request", "part": "query", "field_path": [name], "name": name,
                "type": "unknown", "status_code": None, "mime_type": None,
                "sensitive": {"labels": set(), "field_matched": False, "value_matched": False},
                "in": {"code": False, "spec": False, "log": False},
                "sensitive_from": {"code": False, "spec": False, "log": False},
            }
        merged[key]["in"]["log"] = True

    # A logged body (masked: keys and value types, never values) names body fields. One the code or spec declares is
    # that row whatever its media type; a response field matches its status, or a declared row with no status.
    for (direction, status, path), kind in sorted((log_body_fields or {}).items(),
                                                  key=lambda item: (item[0][0], item[0][1] or "", item[0][2])):
        same = [k for k in merged if k[0] == direction and k[1] == "body" and k[2] == path and k[3] in (status, None)]
        key = next((k for k in same if k[3] == status), same[0] if same else None)
        if key is None:
            key = (direction, "body", path, status, "application/json")
            merged[key] = {
                "direction": direction, "part": "body", "field_path": list(path), "name": field_name(path),
                "type": kind, "status_code": status, "mime_type": "application/json",
                "sensitive": {"labels": set(), "field_matched": False, "value_matched": False},
                "in": {"code": False, "spec": False, "log": False},
                "sensitive_from": {"code": False, "spec": False, "log": False},
            }
        merged[key]["in"]["log"] = True
        if found := (log_body_labels or {}).get(path):
            merged[key]["sensitive"]["labels"] |= found
            merged[key]["sensitive"]["field_matched"] = True
            merged[key]["sensitive_from"]["log"] = True

    fields = []
    for field in merged.values():
        field["sensitive"]["labels"] = sorted(field["sensitive"]["labels"])
        fields.append(field)

    if not (code and spec and compare and code.flattened.comparable and spec.flattened.comparable):
        return fields, None
    mismatch = []
    for key, field in merged.items():
        if key not in types:  # log-only names are evidence, not a code/spec schema mismatch
            continue
        seen = types[key]
        if "code" not in seen:
            kind = "not_in_code"
        elif "spec" not in seen:
            kind = "not_in_spec"
        elif seen["code"] != seen["spec"] and "unknown" not in (seen["code"], seen["spec"]):
            kind = "type_differs"
        else:
            continue
        mismatch.append(
            {
                "direction": field["direction"],
                "part": field["part"],
                "name": field["name"],
                "field_path": list(field["field_path"]),
                "status_code": field["status_code"],
                "mime_type": field["mime_type"],
                "kind": kind,
            }
        )
    return fields, mismatch
