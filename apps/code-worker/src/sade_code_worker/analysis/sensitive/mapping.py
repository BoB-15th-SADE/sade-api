"""Project declaration decisions onto dev-v2's shared Mapper field keys."""
import json

from sade_common.fields import field_key, flatten_fields


def mapping_payload(bundle, report):
    """Return the common field list and projection-limit issues.

    Declaration occurrences and typed paths remain in the detailed report.
    Only keys actually exposed by flatten_fields are sent to the Mapper.
    """
    grouped = {}
    for decision in report["fields"]:
        target = decision["target"]
        if "." not in target["location"]:
            # Whole unresolved responses have no shared field key. Their
            # unresolved state and source remain in the detailed report.
            continue
        direction, part = target["location"].split(".", 1)
        path = [segment["property"] if "property" in segment else
                "[]" if "items" in segment else "{key}" for segment in target["path"]]
        row = dict(direction=direction, part=part, field_path=path,
                   status_code=target["status_code"], mime_type=target["media_type"])
        key = (target["inventory_at"], field_key(row))
        grouped.setdefault(key, []).append(decision)

    payload, issues, exposed = [], [], set()
    for index, api in enumerate(bundle["inventory"]["apis"]):
        inventory_at = f"/apis/{index}"
        if api["method"] in (None, "*") or api["path"] is None:
            issues.append(dict(code="API_IDENTITY_UNRESOLVED", artifact="code_inventory.json",
                               at=inventory_at, detail="No concrete API identity for Mapper classification."))
            continue
        for row in flatten_fields(bundle["inventory"], api=api).rows:
            key = (inventory_at, field_key(row))
            if key in exposed:
                continue
            exposed.add(key)
            decisions = grouped.get(key, [])
            # Literal [] / {key} property names must not inherit array/Map labels.
            typed_paths = {json.dumps(d["target"]["path"], sort_keys=True) for d in decisions}
            ambiguous = len(typed_paths) > 1
            labels = sorted({m["type_id"] for d in decisions if d["state"] == "detected"
                             for m in d["matches"] if not m["excluded"]}) if not ambiguous else []
            payload.append(dict(service=api["service"]["name"], method=api["method"], path=api["path"],
                                direction=row["direction"], part=row["part"], field_path=row["field_path"],
                                status_code=row["status_code"], mime_type=row["mime_type"],
                                labels=labels, field_matched=bool(labels)))
            if ambiguous or not decisions:
                issues.append(dict(code="MAPPING_FIELD_UNRESOLVED", artifact="code_inventory.json",
                                   at=inventory_at, detail="Shared field key is ambiguous or has no declaration decision."))

    for key, decisions in grouped.items():
        # Ordinary body roots intentionally have no shared row.
        if key not in exposed and any(d["state"] == "detected" for d in decisions):
            target = decisions[0]["target"]
            api = target["api"]
            if api["method"] in (None, "*") or api["path"] is None:
                continue  # The API identity issue retains this unassignable evidence.
            direction, part, path, status, media = key[1]
            typed_paths = {json.dumps(d["target"]["path"], sort_keys=True) for d in decisions}
            if len(typed_paths) != 1:
                issues.append(dict(code="MAPPING_FIELD_UNRESOLVED", artifact="code_inventory.json",
                    at=target["schema_at"], inventory_at=target["inventory_at"],
                    detail="Typed paths cannot be collapsed into a single shared field key."))
                continue
            payload.append(dict(service=api["service"], method=api["method"], path=api["path"],
                direction=direction, part=part, field_path=list(path), status_code=status, mime_type=media,
                labels=sorted({m["type_id"] for d in decisions if d["state"] == "detected"
                               for m in d["matches"] if not m["excluded"]}), field_matched=True))
    return payload, issues
