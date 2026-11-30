"""Choose an automatic API owner from code scan evidence."""


def automatic_assignment(code: dict) -> tuple[list[str], str] | None:
    candidates = code.get("owner_candidates")
    if not isinstance(candidates, list):
        return None
    handles = list(dict.fromkeys(candidate["handle"] for candidate in candidates))
    if handles:
        return handles, "codeowners"
    last_change = code.get("last_change") or {}
    login = last_change.get("author_login") if isinstance(last_change, dict) else None
    if isinstance(login, str) and login.strip():
        return [f"@{login.strip().lstrip('@')}"], "last_editor"
    return [], "none"
