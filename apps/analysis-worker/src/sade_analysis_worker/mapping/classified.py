"""Whether every field of one code API was read and classified: per API, so a gap elsewhere in the scan does not
leave this API "partial" (the screen and priority both read it)."""

from sade_common.fields import flatten_fields

# Issues that leave every field of an API known (the same set as code-worker analysis/sensitive/pipeline.py), and the
# scan-wide issues about which routes exist or under what prefix: neither leaves the fields of a found API unread.
FIELDS_KNOWN = frozenset({"COMMIT_UNKNOWN", "API_HISTORY_UNAVAILABLE", "SERVICE_NAME_FALLBACK",
                          "ACCESS_DECLARATION_UNRESOLVED", "ACCESS_ARGUMENTS_UNRESOLVED", "MEDIA_TYPE_UNRESOLVED",
                          "RESPONSE_STATUS_UNRESOLVED", "PLAIN_PHP_MAPPING", "MAPPING_PROFILE_DEPENDENT"})
ROUTE_LIST_ISSUES = frozenset({"API_MAPPING_UNRESOLVED", "PATH_PREFIX_UNRESOLVED"})


def _unread_here(issues, index: int) -> bool:
    """An issue that may have left a field of API `index` unread: one on this API, a wrapper issue that lists it, or a
    scan-wide one other than ROUTE_LIST_ISSUES. An unresolved type under /$defs is already an unresolved field."""
    me = f"/apis/{index}"
    for issue in issues:
        code = issue.get("code")
        if code in FIELDS_KNOWN:
            continue
        at = str(issue.get("at") or "")
        if at.startswith("/apis/"):
            detail = str(issue.get("detail") or "")
            if "/".join(at.split("/")[:3]) == me or f"{me}," in detail or f"{me})" in detail or "…)" in detail:
                return True
        elif at.startswith("/$defs/") and code == "TYPE_UNRESOLVED":
            continue
        elif code not in ROUTE_LIST_ISSUES:
            return True
    return False


def code_fields_classified(ref) -> bool:
    analysis = ref.inputs.code_analysis or {}
    status = analysis.get("status")
    if ref.inputs.code_sensitive is None or status not in ("completed", "partial"):
        return False
    scan = (ref.inputs.code_inventory or {}).get("scan") or {}
    if scan.get("status") in ("failed", "unsupported"):
        return False
    if not flatten_fields(ref.inputs.code_inventory, api=ref.api).comparable:
        return False
    if status == "completed" or f"/apis/{ref.index}" in (analysis.get("classified_apis") or ()):
        return True
    # The stored classification lists no API once any scan-wide issue exists; read this API's own issues instead.
    # The classifier read every field of this API itself (apis_fully_read); a result without that per-API record
    # (an older one) cannot be told per API.
    if f"/apis/{ref.index}" not in (analysis.get("apis_fully_read") or ()):
        return False
    return not _unread_here(scan.get("issues") or [], ref.index)
